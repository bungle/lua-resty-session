local session = require "resty.session"


local before_each = before_each
local describe = describe
local assert = assert
local pairs = pairs
local ipairs = ipairs
local type = type
local it = it


local cookie_name = "reuse_cookie"


local function extract_cookie(cookies)
  if type(cookies) == "table" then
    for _, v in ipairs(cookies) do
      local m = ngx.re.match(v, cookie_name .. "=([\\w-]+);")
      if m then
        return m[1]
      end
    end
    return nil
  end

  local m = cookies and ngx.re.match(cookies, cookie_name .. "=([\\w-]+);")
  return m and m[1] or nil
end


local remember_cookie_name = "reuse_remember_cookie"


local function extract_remember_cookie(cookies)
  for _, v in ipairs(cookies) do
    local m = ngx.re.match(v, remember_cookie_name .. "=([\\w-]+);")
    if m then
      return m[1]
    end
  end
end


describe("session: reuse detection", function()
  local records
  local fail_sets
  local fail_gets
  local race_once
  local sets

  -- a revocation storage that keeps its records in a table
  local store = {
    get = function(_, _, key)
      if fail_gets then
        return nil, "connection refused"
      end
      return records[key]
    end,
    set = function(_, _, key, value)
      sets = sets + 1
      if fail_sets and sets >= fail_sets then
        return nil, "connection refused"
      end
      records[key] = value
      return true
    end,
    add = function(_, _, key, value)
      if race_once then
        -- another request exchanges the session just before this one claims it
        race_once = nil
        records[key] = "9999999999:raced"
        return false
      end
      if records[key] then
        return false
      end
      records[key] = value
      return true
    end,
  }

  local function initialize(overrides)
    records = {}
    fail_sets = nil
    fail_gets = nil
    race_once = nil
    sets = 0
    local conf = {
      cookie_name = cookie_name,
      storage = "cookie",
      revocation = store,
      revocation_cache_ttl = 0,
      revocation_error_cache_ttl = 0,
      revocation_fail_mode = "closed",
      exchange_once = true,
      reuse_detection = true,
      stale_ttl = 2,
    }
    for k, v in pairs(overrides or {}) do
      conf[k] = v
    end
    session.init(conf)
  end

  local function open(cookie)
    session.__set_ngx_var({
      ["cookie_" .. cookie_name] = cookie,
    })
    local s = session.new()
    local ok, err = s:open()
    if not ok then
      s:close()
      return nil, err
    end
    return s
  end

  local function login()
    local cookies = {}
    session.__set_ngx_header(cookies)
    local s = session.new()
    s:set("key", "value")
    assert(s:save())
    s:close()
    return extract_cookie(cookies["Set-Cookie"])
  end

  -- what a refresh does: open the cookie and save it under a new session id
  local function rotate(cookie)
    local s = assert(open(cookie))
    local cookies = {}
    session.__set_ngx_header(cookies)
    assert(s:save())
    s:close()
    local rotated = extract_cookie(cookies["Set-Cookie"])
    assert.not_equals(cookie, rotated)
    return rotated
  end

  -- stale ttl passes: every exchanged session is now past the time it could be read
  local function pass_stale_ttl()
    for key, value in pairs(records) do
      local successor = value:match("^%d+:(.+)$")
      if successor then
        -- a time in the past (the time 1 is the one of the records of a revoked chain)
        records[key] = "2:" .. successor
      end
    end
  end

  local function assert_rejected(cookie, message)
    local s, err = open(cookie)
    assert.is_nil(s)
    assert.equals(message, err)
  end

  before_each(function()
    initialize()
  end)

  it("revokes the sessions of whoever saved first when the original cookie is used after stale ttl", function()
    local original = login()
    local thief = rotate(original)

    pass_stale_ttl()

    assert_rejected(original, "session reused")
    assert_rejected(thief, "session revoked")
  end)

  it("revokes the whole chain of exchanges", function()
    local original = login()
    local second = rotate(original)
    local third = rotate(second)
    local fourth = rotate(third)

    pass_stale_ttl()

    assert_rejected(original, "session reused")
    assert_rejected(second, "session revoked")
    assert_rejected(third, "session revoked")
    assert_rejected(fourth, "session revoked")
  end)

  it("revokes the user's session when a copy of an old cookie is used later", function()
    local original = login()
    local user = rotate(original)

    pass_stale_ttl()

    -- the copy can be used only within stale ttl, and this one comes later
    assert_rejected(original, "session reused")
    assert_rejected(user, "session revoked")
  end)

  it("keeps the exchanged session readable within stale ttl without revoking anything", function()
    local original = login()
    local rotated = rotate(original)

    local s = assert(open(original))
    assert.equals("value", s:get("key"))
    s:close()

    s = assert(open(rotated))
    assert.equals("value", s:get("key"))
    s:close()
  end)

  it("keeps another login usable", function()
    local original = login()
    rotate(original)
    local other = login()

    pass_stale_ttl()
    assert_rejected(original, "session reused")

    local s = assert(open(other))
    assert.equals("value", s:get("key"))
    s:close()
  end)

  it("revokes the chain again until it is revoked when the store failed", function()
    local original = login()
    local second = rotate(original)
    local third = rotate(second)

    pass_stale_ttl()

    -- the first write after the end of the chain fails, the record of the
    -- original session is written last
    fail_sets = sets + 2
    local s, err = open(original)
    assert.is_nil(s)
    assert.equals("unable to revoke reused session (connection refused)", err)

    -- the original session still points to its successor, so a retry finds it
    local still_exchanged = 0
    for _, value in pairs(records) do
      if value:match("^%d+:.+$") then
        still_exchanged = still_exchanged + 1
      end
    end
    assert.is_true(still_exchanged >= 1)

    fail_sets = nil
    assert_rejected(original, "session reused")
    assert_rejected(second, "session revoked")
    assert_rejected(third, "session revoked")
  end)

  it("rejects the cookie in open fail mode when the store fails", function()
    initialize({ revocation_fail_mode = "open" })
    local original = login()
    rotate(original)

    pass_stale_ttl()
    fail_sets = sets + 1

    assert_rejected(original, "session reused")
  end)

  it("revokes only the exchanged session when reuse detection is disabled", function()
    initialize({ reuse_detection = false })
    local original = login()
    local rotated = rotate(original)

    pass_stale_ttl()

    assert_rejected(original, "session revoked")

    local s = assert(open(rotated))
    assert.equals("value", s:get("key"))
    s:close()
  end)

  it("revokes the remember cookies exchanged from a reused remember cookie", function()
    initialize({ remember = true, remember_cookie_name = remember_cookie_name })

    local headers = {}
    session.__set_ngx_header(headers)
    local s = session.new()
    s:set("key", "value")
    assert(s:save())
    s:close()
    local remember_cookie = extract_remember_cookie(headers["Set-Cookie"])
    assert.is_string(remember_cookie)

    local function restore(cookie)
      local response_headers = {}
      session.__set_ngx_header(response_headers)
      session.__set_ngx_var({
        ["cookie_" .. remember_cookie_name] = cookie,
      })
      local restored = session.new()
      local ok = restored:open()
      restored:close()
      return ok, response_headers
    end

    -- the first restore exchanges the remember cookie for a new one
    local ok, response_headers = restore(remember_cookie)
    assert.is_true(ok)
    local rotated_remember_cookie = extract_remember_cookie(response_headers["Set-Cookie"])
    assert.is_string(rotated_remember_cookie)

    pass_stale_ttl()

    -- the old remember cookie is not accepted, and takes the new one with it
    assert.is_nil(restore(remember_cookie))
    assert.is_nil(restore(rotated_remember_cookie))
  end)

  it("does not revoke the chain again once it is cached as revoked", function()
    initialize({ revocation_cache_ttl = 60 })
    local original = login()
    local thief = rotate(original)

    -- the worker cache holds the time of the exchange, so stale ttl has to pass
    ngx.sleep(3)

    assert_rejected(original, "session reused")
    local sets_after_revoke = sets

    -- cached as revoked, so it is neither revoked again nor reported as reused
    assert_rejected(original, "session revoked")
    assert_rejected(thief, "session revoked")
    assert.equals(sets_after_revoke, sets)
  end)

  it("detects a reuse from the cached time of the exchange", function()
    initialize({ revocation_cache_ttl = 60 })
    local original = login()
    local thief = rotate(original)

    -- cached as exchanged, and readable until stale ttl passes
    local s = assert(open(original))
    s:close()

    ngx.sleep(3)

    assert_rejected(original, "session reused")
    assert_rejected(thief, "session revoked")
  end)

  it("follows the chain when the session is exchanged while it is revoked", function()
    local original = login()
    local s = assert(open(original))

    race_once = true
    session.__set_ngx_header({})
    assert.is_true(s:destroy())

    -- the session, and the end of the chain that the race left behind
    local marks = 0
    for _, value in pairs(records) do
      if value == "1" then
        marks = marks + 1
      end
    end
    assert.equals(2, marks)
  end)

  it("fails the logout when the store cannot be read in closed fail mode", function()
    local original = login()
    local rotated = rotate(original)

    -- the session was exchanged, so the logout has to read the record to reach the rest of the chain
    local s = assert(open(original))

    fail_gets = true
    session.__set_ngx_header({})
    local ok, err = s:destroy()
    assert.is_nil(ok)
    assert.equals("unable to mark session revoked (unable to read session exchange (connection refused))", err)

    fail_gets = nil
    assert.is_true(s:destroy())
    assert_rejected(original, "session revoked")
    assert_rejected(rotated, "session revoked")
  end)

  it("lets the logout go on when the store cannot be read in open fail mode", function()
    initialize({ revocation_fail_mode = "open" })
    local original = login()
    rotate(original)
    local s = assert(open(original))

    fail_gets = true
    session.__set_ngx_header({})
    assert.is_true(s:destroy())
  end)

  it("requires exchange once", function()
    session.init({
      cookie_name = cookie_name,
      storage = "cookie",
      revocation = store,
      reuse_detection = true,
    })

    assert.has_error(function()
      session.new()
    end, "reuse_detection requires exchange_once")
  end)
end)
