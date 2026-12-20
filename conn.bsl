//*
MySQL / MariaDB 连接：TCP、握手 v10、认证（mysql_native_password、caching_sha2_password 的快速认证）、文本查询（COM_QUERY）。
caching_sha2_password 服务器缓存里没有这个用户时要完整认证（TLS 或 RSA 公钥加密密码）：TLS 升级还没做，现在报 error.full_auth_needed
（先用 mysql 客户端登录一次就进缓存了）。

    var c = try Conn.connect(a, io.blocking(), io.Address.localhost(53306), .{ .user = "basalt", .password = "basalt", .database = "basalt" });
    defer c.close();
    var r = try c.query("select 1, 'x', null");
    defer r.deinit();
*//

import std.core.collections.{List};
import std.core.mem;
import std.io;
import std.db;
import .protocol.{Writer, Reader, Packet, frame, parse_handshake, parse_ok, parse_err, native_password, caching_sha2_password};
import .protocol.{client_long_password, client_protocol_41, client_transactions, client_secure_connection, client_multi_results, client_plugin_auth, client_connect_with_db, client_deprecate_eof};

const client_plugin_auth_lenenc_client_data: u32 = 0x200000;

pub const Options = struct {
    user: []const u8,
    password: []const u8 = "",
    database: []const u8 = "",
};

/// 文本结果：cells[行 * ncols + 列]，NULL 是 null
pub const Result = struct {
    a: mem.Allocator,
    ncols: usize = 0,
    names: List([]const u8),
    cells: List(?[]const u8),
    affected_rows: u64 = 0,
    last_insert_id: u64 = 0,

    pub fn deinit(self: *Result) void {
        for n in self.names.items { mem.free(self.a, n); }
        for c in self.cells.items { if (c) |v| mem.free(self.a, v); }
        self.names.deinit();
        self.cells.deinit();
    }

    pub fn rows(self: *const Result) usize {
        return if (self.ncols == 0) 0 else self.cells.items.len / self.ncols;
    }

    pub fn get(self: *const Result, row: usize, col: usize) ?[]const u8 {
        return self.cells.items[row * self.ncols + col];
    }

    /// 第 row 行按位置解码成 Row（std.db.decode：字段顺序就是列顺序；文本和字节的切片指着结果里的拷贝，到 deinit 前有效）
    pub fn decode(self: *const Result, Row: type, row: usize) !Row {
        const ref = RowRef{ .res = self, .row = row };
        return db.decode(Row, &ref);
    }
};

const RowRef = struct {
    res: *const Result,
    row: usize,

    pub fn column(self: *const RowRef, T: type, i: i32) !T {
        return db.parse_text(T, self.res.get(self.row, i as usize));
    }
};

pub const Conn = struct {
    a: mem.Allocator,
    io: io.Io,
    sock: io.TcpStream,
    w: Writer,
    rbuf: List(u8),
    consumed: usize = 0,
    seq: u8 = 0,
    caps: u32 = 0,
    // 最近一次 ERR 包：错误码、SQLSTATE、说明
    last_code: u16 = 0,
    last_state: [5]u8 = undefined,
    last_message: List(u8),

    pub fn connect(a: mem.Allocator, stream_io: io.Io, addr: io.Address, opts: Options) !Conn {
        const sock = try io.TcpStream.connect(stream_io, addr);
        var c = Conn{ .a = a, .io = stream_io, .sock = sock, .w = Writer.init(a), .rbuf = List(u8).init(a), .last_message = List(u8).init(a) };
        errdefer c.close();
        try c.handshake(opts);
        return c;
    }

    pub fn close(self: *Conn) void {
        self.w.clear();
        self.w.com_quit();
        self.flush() catch {};
        self.sock.close(self.io);
        self.w.deinit();
        self.rbuf.deinit();
        self.last_message.deinit();
    }

    fn flush(self: *Conn) !void {
        try self.sock.write_all(self.io, self.w.bytes());
        self.w.clear();
    }

    /// 读一个包（内容在下一次读之前有效）；记下它的序号
    fn read_packet(self: *Conn) !Packet {
        if (self.consumed != 0) {
            const rest = self.rbuf.items.len - self.consumed;
            for i in [0..rest) { self.rbuf.items[i] = self.rbuf.items[self.consumed + i]; }
            self.rbuf.items = self.rbuf.items[0..rest];
            self.consumed = 0;
        }
        while (true) {
            var used: usize = 0;
            if (frame(self.rbuf.items, &used)) |p| {
                self.consumed = used;
                self.seq = p.seq +% 1;
                return p;
            }
            var tmp: [8192]u8 = undefined;
            const n = try self.sock.read(self.io, &tmp);
            if (n == 0) return error.connection_closed;
            self.rbuf.append_slice(tmp[0..n]);
        }
    }

    fn remember_error(self: *Conn, body: []const u8) void {
        const e = parse_err(body) catch return;
        self.last_code = e.code;
        for i in [0..5) { self.last_state[i] = if (i < e.state.len) e.state[i] else '0'; }
        self.last_message.items = self.last_message.items[0..0];
        self.last_message.append_slice(e.message);
    }

    fn handshake(self: *Conn, opts: Options) !void {
        const first = try self.read_packet();
        if (first.body.len != 0 and first.body[0] == 0xff) {
            self.remember_error(first.body);
            return error.server_error;
        }
        const h = try parse_handshake(first.body);
        var caps: u32 = client_long_password | client_protocol_41 | client_transactions | client_secure_connection | client_multi_results | client_plugin_auth | client_plugin_auth_lenenc_client_data;
        if (opts.database.len != 0) caps |= client_connect_with_db;
        caps &= h.capabilities | client_connect_with_db;
        self.caps = caps;
        const plugin: []const u8 = if (h.auth_plugin.len != 0) h.auth_plugin else "mysql_native_password";
        var nonce = h.nonce;
        var tok20: [20]u8 = undefined;
        var tok32: [32]u8 = undefined;
        const token = self.token_for(plugin, opts.password, &nonce, &tok20, &tok32) ?? return error.unsupported_auth;
        // HandshakeResponse41（序号 1）
        self.w.clear();
        const at = self.w.begin(first.seq +% 1);
        self.w.int4(caps);
        self.w.int4(0x0100_0000); // max packet：16M
        self.w.int1(45); // utf8mb4_general_ci
        self.w.zeros(23);
        self.w.cstr(opts.user);
        self.w.lenenc(token.len as u64);
        self.w.raw(token);
        if (opts.database.len != 0) self.w.cstr(opts.database);
        self.w.cstr(plugin);
        self.w.end(at);
        try self.flush();
        try self.finish_auth(opts, &nonce, plugin);
    }

    fn token_for(self: *Conn, plugin: []const u8, password: []const u8, nonce: []const u8, t20: *[20]u8, t32: *[32]u8) ?[]const u8 {
        _ = self;
        if (plugin == "mysql_native_password") return native_password(t20, password, nonce);
        if (plugin == "caching_sha2_password") return caching_sha2_password(t32, password, nonce);
        return null;
    }

    // 认证的往返：OK 就完了；AuthSwitchRequest（0xfe）换插件；AuthMoreData（0x01）是 caching_sha2 的快速认证结果
    fn finish_auth(self: *Conn, opts: Options, nonce0: *[20]u8, plugin0: []const u8) !void {
        var plugin = plugin0;
        var nonce: []const u8 = nonce0[0..];
        while (true) {
            const p = try self.read_packet();
            if (p.body.len == 0) return error.bad_packet;
            const h = p.body[0];
            if (h == 0x00) return; // OK
            if (h == 0xff) {
                self.remember_error(p.body);
                return error.server_error;
            }
            if (h == 0xfe) { // AuthSwitchRequest：插件名\0 + 新的 nonce（末尾有个 0）
                var r = Reader{ .b = p.body };
                _ = try r.int1();
                plugin = try r.cstr();
                var d = r.rest();
                if (d.len != 0 and d[d.len - 1] == 0) d = d[0 .. d.len - 1];
                nonce = d;
                var t20: [20]u8 = undefined;
                var t32: [32]u8 = undefined;
                const token = self.token_for(plugin, opts.password, nonce, &t20, &t32) ?? return error.unsupported_auth;
                self.w.clear();
                const at = self.w.begin(p.seq +% 1);
                self.w.raw(token);
                self.w.end(at);
                try self.flush();
            } else if (h == 0x01) { // AuthMoreData：0x03 快速认证成功（后面还有一个 OK），0x04 要完整认证
                if (p.body.len >= 2 and p.body[1] == 0x03) continue;
                return error.full_auth_needed;
            } else {
                return error.bad_packet;
            }
        }
    }

    /// 文本查询（COM_QUERY）
    pub fn query(self: *Conn, sql: []const u8) !Result {
        self.w.clear();
        self.w.com_query(sql);
        try self.flush();
        var res = Result{ .a = self.a, .names = List([]const u8).init(self.a), .cells = List(?[]const u8).init(self.a) };
        errdefer res.deinit();
        const first = try self.read_packet();
        if (first.body.len == 0) return error.bad_packet;
        if (first.body[0] == 0xff) {
            self.remember_error(first.body);
            return error.server_error;
        }
        if (first.body[0] == 0x00) { // OK：没有结果集
            const ok = try parse_ok(first.body);
            res.affected_rows = ok.affected_rows;
            res.last_insert_id = ok.last_insert_id;
            return res;
        }
        var r = Reader{ .b = first.body };
        const ncols = ((try r.lenenc()) ?? return error.bad_packet) as usize;
        res.ncols = ncols;
        // 列定义：每列一个包（catalog、schema、table、org_table、name、org_name 都是 lenenc 字符串，后面一块固定的）
        for i in [0..ncols) {
            _ = i;
            const cp = try self.read_packet();
            var cr = Reader{ .b = cp.body };
            _ = try cr.lenenc_str(); // catalog
            _ = try cr.lenenc_str(); // schema
            _ = try cr.lenenc_str(); // table
            _ = try cr.lenenc_str(); // org_table
            const name = (try cr.lenenc_str()) ?? "";
            res.names.push(mem.dupe(self.a, u8, name));
        }
        if ((self.caps & client_deprecate_eof) == 0) _ = try self.read_packet(); // 列后的 EOF
        // 行：每行一个包，每个值是 lenenc 字符串（NULL 是 0xfb）；0xfe 开头的短包是结束（EOF / OK）
        while (true) {
            const rp = try self.read_packet();
            if (rp.body.len == 0) return error.bad_packet;
            if (rp.body[0] == 0xff) {
                self.remember_error(rp.body);
                return error.server_error;
            }
            if (rp.body[0] == 0xfe and rp.body.len < 0xffffff) return res;
            var rr = Reader{ .b = rp.body };
            for i in [0..ncols) {
                _ = i;
                if (try rr.lenenc_str()) |v| res.cells.push(mem.dupe(self.a, u8, v)) else res.cells.push(null);
            }
        }
    }

    pub fn error_message(self: *const Conn) []const u8 {
        return self.last_message.items;
    }
};
