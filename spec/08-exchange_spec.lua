local session = require "resty.session"


local before_each = before_each
local describe = describe
local ipairs = ipairs
local assert = assert
local pairs = pairs
local sleep = ngx.sleep
local type = type
local it = it


local storage_configs = {
  file = {
    suffix = "session",
  },
  shm = {
    prefix = "sessions",
  },
  redis = {
    prefix = "sessions",
    password = "password",
  },
  memcached = {
    prefix = "sessions",
  },
}


local cookie_name = "session_cookie"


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


local remember_cookie_name = "remember_cookie"


local function extract_remember_cookie(cookies)
  for _, v in ipairs(cookies) do
    local m = ngx.re.match(v, remember_cookie_name .. "=([\\w-]+);")
    if m then
      return m[1]
    end
  end
end


local function open_session(session_cookie, remember_cookie)
  session.__set_ngx_var({
    ["cookie_" .. cookie_name] = session_cookie,
    ["cookie_" .. remember_cookie_name] = remember_cookie,
  })

  local s = session.new()
  local ok, err = s:open()
  if not ok then
    return nil, err
  end

  return s
end


-- saves the session and returns the new session cookie
local function save_session(s)
  local headers = {}
  session.__set_ngx_header(headers)
  local ok, err = s:save()
  return ok and extract_cookie(headers["Set-Cookie"]), err, headers
end


local function create_session()
  local s = session.new()
  s:set("key", "value")
  local cookie, err = save_session(s)
  assert.is_nil(err)
  assert.is_string(cookie)
  s:close()
  return cookie
end


local function configure(st, overrides)
  local conf = {
    cookie_name = cookie_name,
    storage = st,
    exchange_once = true,
    stale_ttl = 1,
  }
  conf[st] = storage_configs[st]
  for k, v in pairs(overrides or {}) do
    conf[k] = v
  end
  session.init(conf)
end


for _, st in ipairs({
  "file",
  "shm",
  "redis",
  "memcached",
}) do
  describe("[#" .. st .. "] exchange once", function()
    before_each(function()
      configure(st)
    end)

    it("only the first save of a session exchanges it", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))

      local cookie1, err = save_session(s1)
      assert.is_nil(err)
      assert.is_string(cookie1)

      local cookie2, headers
      cookie2, err, headers = save_session(s2)
      assert.is_falsy(cookie2)
      assert.equals("session is stale", err)
      assert.is_nil(headers["Set-Cookie"])

      -- the loser can still read the session
      assert.equals("value", s2:get("key"))

      -- and it does not try to save again
      cookie2, err = save_session(s2)
      assert.is_falsy(cookie2)
      assert.equals("session is stale", err)

      -- the winner can be exchanged again
      local s3 = assert(open_session(cookie1))
      local cookie3
      cookie3, err = save_session(s3)
      assert.is_nil(err)
      assert.is_string(cookie3)
    end)

    it("the exchanged session can be read until stale ttl passes", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      assert(save_session(s1))

      local s2 = assert(open_session(cookie))
      assert.equals("value", s2:get("key"))

      sleep(3)

      local s3, err = open_session(cookie)
      assert.is_nil(s3)
      assert.is_string(err)
    end)

    it("touch and refresh of a stale session send no cookie", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))
      assert(save_session(s1))

      local cookie2, err = save_session(s2)
      assert.is_falsy(cookie2)
      assert.equals("session is stale", err)

      local headers = {}
      session.__set_ngx_header(headers)
      assert.is_true(s2:touch())
      assert.is_true(s2:refresh())
      assert.is_nil(headers["Set-Cookie"])
    end)

    it("destroy before save prevents the exchange", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))

      session.__set_ngx_header({})
      assert.is_true(s1:destroy())

      local cookie2, err = save_session(s2)
      assert.is_falsy(cookie2)
      assert.equals("session is stale", err)
    end)

    it("destroy after save destroys the session it was exchanged for", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))

      local cookie1 = assert(save_session(s1))
      assert(open_session(cookie1))

      session.__set_ngx_header({})
      assert.is_true(s2:destroy())

      local s3 = open_session(cookie1)
      assert.is_nil(s3)
    end)

    it("a stale session can be destroyed", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))

      local cookie1 = assert(save_session(s1))

      local cookie2, err = save_session(s2)
      assert.is_falsy(cookie2)
      assert.equals("session is stale", err)

      local headers = {}
      session.__set_ngx_header(headers)
      assert.is_true(s2:destroy())
      assert.is_not_nil(headers["Set-Cookie"])

      assert.is_nil(open_session(cookie1))
    end)

    it("destroy follows the chain of exchanges", function()
      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))

      local cookie1 = assert(save_session(s1))
      local cookie2 = assert(save_session(assert(open_session(cookie1))))

      session.__set_ngx_header({})
      assert.is_true(s2:destroy())

      assert.is_nil(open_session(cookie1))
      assert.is_nil(open_session(cookie2))
    end)

    it("only the first restore from a remember cookie exchanges it", function()
      configure(st, { remember = true, remember_cookie_name = remember_cookie_name })

      local s = session.new()
      s:set("key", "value")
      local _, err, headers = save_session(s)
      assert.is_nil(err)
      local remember_cookie = extract_remember_cookie(headers["Set-Cookie"])
      assert.is_string(remember_cookie)

      local headers1 = {}
      session.__set_ngx_header(headers1)
      local s1 = assert(open_session(nil, remember_cookie))
      assert.is_string(extract_cookie(headers1["Set-Cookie"]))
      assert.is_string(extract_remember_cookie(headers1["Set-Cookie"]))

      -- the second restore opens the session, but only for reading
      local headers2 = {}
      session.__set_ngx_header(headers2)
      local s2 = assert(open_session(nil, remember_cookie))
      assert.equals("value", s2:get("key"))
      assert.is_nil(headers2["Set-Cookie"])

      local cookie2
      cookie2, err = save_session(s2)
      assert.is_falsy(cookie2)
      assert.equals("session is stale", err)

      s1:close()
    end)

    it("both saves exchange the session when exchange once is disabled", function()
      configure(st, { exchange_once = false })

      local cookie = create_session()

      local s1 = assert(open_session(cookie))
      local s2 = assert(open_session(cookie))

      local cookie1, err = save_session(s1)
      assert.is_nil(err)
      assert.is_string(cookie1)

      local cookie2
      cookie2, err = save_session(s2)
      assert.is_nil(err)
      assert.is_string(cookie2)
    end)
  end)
end


describe("exchange once with a storage without add", function()
  it("raises an error", function()
    local storage = {
      set = function() return true end,
      get = function() end,
      delete = function() return true end,
    }

    session.init({
      cookie_name = cookie_name,
      storage = storage,
      exchange_once = true,
    })

    assert.has_error(function()
      session.new()
    end, "session storage does not implement add")
  end)
end)
