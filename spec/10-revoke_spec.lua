local storages = require "spec.storages"


local after_each = after_each
local describe = describe
local ipairs = ipairs
local assert = assert
local sleep = ngx.sleep
local type = type
local it = it


local cookie_name = "revoke_cookie"
local remember_cookie_name = "revoke_remember"


local function extract_cookie(name, cookies)
  if type(cookies) ~= "table" then
    cookies = { cookies }
  end

  for _, v in ipairs(cookies) do
    local m = ngx.re.match(v, name .. "=([\\w-]+);")
    if m then
      return m[1]
    end
  end
end


for _, st in ipairs(storages.names) do
  for _, mode in ipairs({ "cookie", "storage" }) do
    describe("Revoke (" .. mode .. " sessions, " .. st .. ")" .. storages.tags(st), function()
      local session

      -- a fresh module, so that the worker-local caches start empty
      local function load_session(overrides)
        package.loaded["resty.session"] = nil
        session = require "resty.session"
        local configuration = {
          cookie_name = cookie_name,
          remember_cookie_name = remember_cookie_name,
          secret = "revoke",
          revoke = { "sid", "subject" },
          revocation_cache_ttl = 0,
          revocation_error_cache_ttl = 0,
        }
        configuration[st] = storages.config(st, "revoke")
        if mode == "cookie" then
          configuration.revocation = st
        else
          configuration.storage = st
        end
        for k, v in pairs(overrides or {}) do
          configuration[k] = v
        end
        session.init(configuration)
        session.__set_ngx_var({})
      end

      after_each(function()
        package.loaded["resty.session"] = nil
      end)

      -- the cookies of a response
      local function save(s)
        local headers = {}
        session.__set_ngx_header(headers)
        local ok, err = s:save()
        if not ok then
          return nil, err
        end
        return {
          session = extract_cookie(cookie_name, headers["Set-Cookie"]),
          remember = extract_cookie(remember_cookie_name, headers["Set-Cookie"]),
        }
      end

      local function open(cookies, configuration)
        session.__set_ngx_var({
          ["cookie_" .. cookie_name] = cookies.session,
          ["cookie_" .. remember_cookie_name] = cookies.remember,
        })
        session.__set_ngx_header({})
        local s = session.new(configuration)
        local ok, err = s:open()
        return s, ok, err
      end

      local function login(values, configuration)
        local s = session.new(configuration)
        if values.subject then s:set_subject(values.subject) end
        if values.sid then s:set_sid(values.sid) end
        if values.issuer then s:set_issuer(values.issuer) end
        local cookies = assert(save(s))
        -- marks are compared in milliseconds
        sleep(0.002)
        return cookies
      end

      local function revoke(options)
        local ok, err = session.revoke(options)
        sleep(0.002)
        return ok, err
      end

      it("revokes the sessions of a sid", function()
        load_session()
        local cookies = login({ subject = "john", sid = "op-1" })
        local other = login({ subject = "john", sid = "op-2" })

        assert.is_true(revoke({ sid = "op-1" }))

        local _, ok, err = open(cookies)
        assert.is_nil(ok)
        assert.equals("session revoked", err)
        _, ok = open(other)
        assert.is_true(ok)
      end)

      it("revokes the sessions of a subject", function()
        load_session()
        local cookies = login({ subject = "john", sid = "op-1" })
        local cookies2 = login({ subject = "john", sid = "op-2" })
        local other = login({ subject = "jane" })

        assert.is_true(revoke({ subject = "john" }))

        local _, ok, err = open(cookies)
        assert.is_nil(ok)
        assert.equals("session revoked", err)
        _, ok, err = open(cookies2)
        assert.is_nil(ok)
        assert.equals("session revoked", err)
        _, ok = open(other)
        assert.is_true(ok)
      end)

      it("does not revoke the sessions authenticated after the revocation", function()
        load_session()
        assert.is_true(revoke({ subject = "john" }))
        local cookies = login({ subject = "john" })

        local _, ok = open(cookies)
        assert.is_true(ok)
      end)

      it("does not revoke the sessions of another issuer", function()
        load_session()
        local a = login({ subject = "john", sid = "op-1", issuer = "https://a.example" })
        local b = login({ subject = "john", sid = "op-1", issuer = "https://b.example" })
        local none = login({ subject = "john", sid = "op-1" })

        assert.is_true(revoke({ issuer = "https://a.example", sid = "op-1" }))

        local _, ok = open(a)
        assert.is_nil(ok)
        _, ok = open(b)
        assert.is_true(ok)
        _, ok = open(none)
        assert.is_true(ok)

        assert.is_true(revoke({ subject = "john" }))

        _, ok = open(b)
        assert.is_true(ok)
        _, ok = open(none)
        assert.is_nil(ok)
      end)

      it("drops only the revoked audience", function()
        load_session()
        local cookies = login({ subject = "john" }, { audience = "a1" })

        local s = open(cookies, { audience = "a2" })
        s:set_subject("jane")
        cookies = assert(save(s))
        sleep(0.002)

        assert.is_true(revoke({ subject = "john" }))

        local ok, err
        s, ok, err = open(cookies, { audience = "a1" })
        assert.is_nil(ok)
        assert.equals("session revoked", err)
        assert.is_false(s:is_existing())

        -- a new login to the revoked audience keeps the other audience
        s:set_subject("john")
        cookies = assert(save(s))

        s, ok = open(cookies, { audience = "a1" })
        assert.is_true(ok)
        assert.equals("john", s:get_subject())
        s, ok = open(cookies, { audience = "a2" })
        assert.is_true(ok)
        assert.equals("jane", s:get_subject())
      end)

      it("does not restore a revoked session from the remember cookie", function()
        load_session()
        local cookies = login({ subject = "john" }, { remember = true })
        assert.is_true(revoke({ subject = "john" }))

        local _, ok = open({ remember = cookies.remember }, { remember = true })
        assert.is_nil(ok)
      end)

      it("keeps the authentication time when the subject does not change", function()
        load_session()
        local cookies = login({ subject = "john" })

        local s = open(cookies)
        assert.is_true(revoke({ subject = "john" }))
        s:set_subject("john")
        cookies = assert(save(s))

        local _, ok, err = open(cookies)
        assert.is_nil(ok)
        assert.equals("session revoked", err)
      end)

      it("starts a new authentication when the subject changes", function()
        load_session()
        local cookies = login({ subject = "john" })

        local s = open(cookies)
        assert.is_true(revoke({ subject = "john" }))
        s:set_subject("jane")
        s:set_subject("john")
        cookies = assert(save(s))

        local _, ok = open(cookies)
        assert.is_true(ok)
      end)

      it("revokes the sessions saved without revoke enabled", function()
        load_session({ revoke = false })
        local cookies = login({ subject = "john" })

        sleep(1) -- the creation time is in seconds
        load_session()
        assert.is_true(revoke({ subject = "john" }))

        local _, ok, err = open(cookies)
        assert.is_nil(ok)
        assert.equals("session revoked", err)
      end)

      it("sees its own revocation despite the cache", function()
        load_session({ revocation_cache_ttl = 10, storage_cache_ttl = 10 })
        local cookies = login({ subject = "john" })
        local _, ok = open(cookies) -- caches that there is no revocation
        assert.is_true(ok)

        assert.is_true(revoke({ subject = "john" }))

        local err
        _, ok, err = open(cookies)
        assert.is_nil(ok)
        assert.equals("session revoked", err)
      end)

      it("checks only the enabled kinds", function()
        load_session({ revoke = { "sid" } })
        local cookies = login({ subject = "john", sid = "op-1" })

        local ok, err = session.revoke({ subject = "john" })
        assert.is_nil(ok)
        assert.equals("revoking sessions by subject is not enabled", err)

        local _
        _, ok = open(cookies)
        assert.is_true(ok)
      end)

      it("fails when not enabled", function()
        load_session({ revoke = false })
        local ok, err = session.revoke({ sid = "op-1" })
        assert.is_nil(ok)
        assert.equals("revoking sessions by sid is not enabled", err)
      end)

      it("requires a ttl without an absolute timeout", function()
        load_session({ absolute_timeout = 0 })
        local ok, err = session.revoke({ sid = "op-1" })
        assert.is_nil(ok)
        assert.equals("revocation ttl is required when sessions have no absolute timeout", err)
        assert.is_true(session.revoke({ sid = "op-1", ttl = 60 }))
      end)

      it("validates the options", function()
        load_session()
        assert.has_error(function() session.revoke() end, "invalid revoke options")
        assert.has_error(function() session.revoke({}) end, "revoke requires either a sid or a subject")
        assert.has_error(function() session.revoke({ sid = "a", subject = "b" }) end,
                         "revoke requires either a sid or a subject")
        assert.has_error(function() session.revoke({ sid = "" }) end, "invalid sid")
        assert.has_error(function() session.revoke({ sid = "a", ttl = 0 }) end, "invalid revoke ttl")
        assert.has_error(function() session.revoke({ subject = "a", audience = "b" }) end,
                         "revoke does not support audience")
      end)
    end)
  end
end


describe("Revoke configuration", function()
  local session = require "resty.session"

  it("accepts only sid and subject", function()
    assert.has_error(function()
      session.new({ revoke = { "audience" }, revocation = "shm" })
    end, "invalid revoke")
  end)

  it("requires a revocation storage with cookie sessions", function()
    assert.has_error(function()
      session.new({ revoke = { "sid" } })
    end, "revoke requires a session storage or a session revocation storage")
  end)
end)
