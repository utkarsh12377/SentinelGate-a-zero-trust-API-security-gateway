-- Atomic token bucket.
-- KEYS[1]  bucket key
-- ARGV[1]  capacity (burst size)
-- ARGV[2]  refill rate, tokens per second
-- ARGV[3]  cost of this request
-- ARGV[4]  key TTL in milliseconds
-- Returns {allowed (1/0), remaining tokens (string), retry_after_ms}
--
-- Runs entirely inside Redis, so concurrent requests can never both spend the
-- last token. Time comes from the Redis server clock, so gateway instances with
-- skewed clocks still share one consistent bucket.

local capacity = tonumber(ARGV[1])
local refill = tonumber(ARGV[2])
local cost = tonumber(ARGV[3])
local ttl = tonumber(ARGV[4])

local t = redis.call('TIME')
local now = tonumber(t[1]) * 1000 + math.floor(tonumber(t[2]) / 1000)

local state = redis.call('HMGET', KEYS[1], 'tokens', 'ts')
local tokens = tonumber(state[1])
local ts = tonumber(state[2])
if tokens == nil or ts == nil then
  tokens = capacity
  ts = now
end
if now > ts then
  tokens = math.min(capacity, tokens + (now - ts) * refill / 1000)
end

local allowed = 0
local retry = 0
if tokens >= cost then
  tokens = tokens - cost
  allowed = 1
else
  retry = math.ceil((cost - tokens) * 1000 / refill)
end

redis.call('HSET', KEYS[1], 'tokens', tostring(tokens), 'ts', tostring(now))
redis.call('PEXPIRE', KEYS[1], ttl)
return {allowed, tostring(tokens), retry}
