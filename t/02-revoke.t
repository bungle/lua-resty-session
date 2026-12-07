use Test::Nginx::Socket;
repeat_each(2);

plan tests => repeat_each() * blocks() * 3;

our $Config = <<'_EOC_';
location = /login {
  content_by_lua_block {
    local session = require "resty.session".new()
    session:set_subject("john")
    session:set_sid("op-session")
    session:set_issuer("https://op.example")
    local ok, err = session:save()
    ngx.say(ok and "logged in" or err)
  }
}

location = /me {
  content_by_lua_block {
    local session, err, exists = require "resty.session".open()
    ngx.say(exists and session:get_subject() or err)
  }
}

location = /backchannel-logout {
  content_by_lua_block {
    -- the claims of the logout token (it would be validated here)
    local logout_token = {
      iss = "https://op.example",
      aud = "client",
      iat = ngx.time(),
      jti = "logout",
      sid = "op-session",
      events = { ["http://schemas.openid.net/event/backchannel-logout"] = {} },
    }
    local ok, err = require "resty.session".revoke(logout_token)
    ngx.say(ok and "revoked" or err)
  }
}

location = /test {
  content_by_lua_block {
    local function login()
      local res = ngx.location.capture("/login")
      local cookies = res.header["Set-Cookie"]
      if type(cookies) ~= "table" then
        cookies = { cookies }
      end
      for _, cookie in ipairs(cookies) do
        local m = ngx.re.match(cookie, "^(session=[^;]+)")
        if m then
          ngx.req.set_header("Cookie", m[1])
        end
      end
      ngx.print(res.body)
    end

    local function get(uri)
      ngx.print(ngx.location.capture(uri).body)
    end

    login()
    get("/me")
    get("/backchannel-logout")
    get("/me")
    -- a login in the same second as the revocation is revoked too
    ngx.sleep(1)
    login()
    get("/me")
  }
}
_EOC_

run_tests();

__DATA__

=== TEST 1: back-channel logout revokes a cookie session by sid
--- http_config
  lua_shared_dict sessions 1m;
  init_by_lua_block {
    require("resty.session").init({
      secret     = "RaJKp8UQW1",
      storage    = "cookie",
      revocation = "shm",
      revoke     = { "sid", "subject" },
    })
  }
--- config eval: $::Config
--- request
GET /test
--- response_body
logged in
john
revoked
session revoked
logged in
john
--- error_code: 200
--- no_error_log
[error]


=== TEST 2: back-channel logout revokes a storage session by sid
--- http_config
  lua_shared_dict sessions 1m;
  init_by_lua_block {
    require("resty.session").init({
      secret  = "RaJKp8UQW1",
      storage = "shm",
      revoke  = { "sid", "subject" },
    })
  }
--- config eval: $::Config
--- request
GET /test
--- response_body
logged in
john
revoked
session revoked
logged in
john
--- error_code: 200
--- no_error_log
[error]
