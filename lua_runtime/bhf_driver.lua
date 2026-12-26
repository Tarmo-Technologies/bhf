-- SPDX-License-Identifier: Apache-2.0
-- bhf Lua fork-server driver. A debug.sethook("l") line hook records edge
-- coverage into the shared BHF_COV_SHM map. Speaks the BHF_FRAMED protocol
-- (matches c_runtime/bhf_driver.c and the Ruby/Perl drivers): fd 1 control pipe,
-- fd 0 input pipe ({u32 LE len, bytes}). A finding errors -> stderr marker + exit 86
-- (no sync byte); an expected rejection (a bad-argument / index-nil error) is
-- swallowed. No third-party fuzzer.

local FINDING_HALT = 86
local TARGET_MODULE = os.getenv("BHF_TARGET_MODULE") or ""

-- ---- Coverage: a line hook folded into a 64KB edge bitmap. ----
-- Line events cost a hook call each, so only the target's own chunks get them:
-- a call/return hook notes which chunk runs and turns the line events on while
-- it is a target chunk (under BHF_TRACE_PREFIX, not this driver or the
-- harness) and off elsewhere. Each chunk gets an integer id and its hash once.
local COV_BITS = 1 << 16
local COV_MASK = COV_BITS - 1
local LINE_IDS = 1 << 24                         -- covered key: chunk id * LINE_IDS + line
local cov = {}                                   -- the edges hit: idx -> true
local new_edges = {}                             -- those that are not in the map's file yet
local written = nil                              -- one that this process put there
local cov_prev = 0
-- On Windows a chunk's path may spell the prefix with the other separator
-- (the target loads from a `/` package path) or another case, so both are
-- compared in one spelling there.
local windows = package.config:sub(1, 1) == "\\"
local function path_key(path)
  if not windows then return path end
  return (path:gsub("\\", "/"):lower())
end
local cov_prefix = path_key(os.getenv("BHF_TRACE_PREFIX") or "")
local covered = {}                               -- covered key -> true
local covered_dumped = 0
local getinfo, sethook = debug.getinfo, debug.sethook

local function fnv_prefix(str)
  local h = 0x811c9dc5
  for k = 1, #str do
    h = ((h ~ str:byte(k)) * 0x01000193) & 0xFFFFFFFF
  end
  return h
end

-- chunk_id[source] is the id of the target chunk from that file, or false for
-- any other file. The source of a chunk made from a string is the string: a
-- target that loads text of its input makes a new one for each, so none of them
-- is kept. chunk_blocks[id][line] is the block of a line that has run.
local chunk_id, chunk_path, chunk_hash, chunk_blocks = {}, {}, {}, {}
local own_sources = {}                           -- this driver and the harness

local function chunk_of(source)
  local id = chunk_id[source]
  if id ~= nil then return id end
  if not source or source:byte() ~= 0x40 then return false end
  id = false
  local path = source:sub(2)
  if not own_sources[source]
      and (cov_prefix == "" or path_key(path):sub(1, #cov_prefix) == cov_prefix) then
    id = #chunk_path + 1
    chunk_path[id] = path
    chunk_hash[id] = fnv_prefix(path)
    chunk_blocks[id] = {}
  end
  chunk_id[source] = id
  return id
end

-- fn_chunk[f] is what `chunk_of` says of function f's chunk (an id, or false),
-- or C_FUNCTION for a C function. Weak: a closure that is collected is
-- forgotten.
local fn_chunk = setmetatable({}, { __mode = "k" })
local C_FUNCTION = 0                             -- chunk ids start at 1

local cur_id, cur_fn, cur_blocks, mask = false, nil, nil, ""
local hook

-- The functions that run, and their ids: depth counts them from the first one
-- called with the hook on. An error that a function catches (`pcall`) ends the
-- ones it called without an event for any: once a C function was called that
-- might, the caller is asked for at each return instead (`stack_holds`). These
-- of the language's own catch none.
local fns, ids, depth, stack_holds = {}, {}, 0, true
local catches_none = {}
for _, library in ipairs({ string, table, math, utf8, os, io, debug }) do
  for _, fn in pairs(library) do catches_none[fn] = true end
end
for _, fn in ipairs({
  assert, error, getmetatable, ipairs, next, pairs, print, rawequal, rawget, rawlen, rawset, select,
  setmetatable, tonumber, tostring, type,
}) do
  catches_none[fn] = true
end

-- A long loop over edges the map already holds teaches nothing, and each line
-- event costs a hook call: after QUIET_LIMIT line events in a row with no new
-- edge, the function they ran in pauses (its line events stop, re-entering it
-- keeps them stopped), and a count hook resumes them every COUNT_WINDOW
-- instructions, so a loop that reaches new code is still traced. Calling a
-- different target function resumes them too. The lines before and after a pause
-- make edges that are none of the target's, so most inputs should end before
-- the limit. (lua_sethook walks the whole call stack, so the mask is changed only
-- when it has to be.)
local QUIET_LIMIT, COUNT_WINDOW = 1024, 100000
local quiet, paused_fn = 0, nil

local function pause()
  paused_fn = cur_fn
  mask = "cr"
  sethook(hook, mask, COUNT_WINDOW)
end

-- The block of a line of the chunk that runs, at its first line event.
local function new_block(line)
  covered[cur_id * LINE_IDS + line] = true
  local h = ((chunk_hash[cur_id] ~ (line & 0xFF)) * 0x01000193) & 0xFFFFFFFF
  h = ((h ~ ((line >> 8) & 0xFF)) * 0x01000193) & 0xFFFFFFFF
  local block = h & COV_MASK
  cur_blocks[line] = block
  return block
end

-- Line events while function `fn` of target chunk `id` runs, unless it is
-- paused; only calls and returns elsewhere.
local function switch_to(id, fn)
  cur_id, cur_fn, cur_blocks = id, fn, chunk_blocks[id]
  local want = (id and fn ~= paused_fn) and "crl" or "cr"
  if want ~= mask then
    mask = want
    quiet = 0
    sethook(hook, mask, (want == "cr" and paused_fn) and COUNT_WINDOW or 0)
  end
end

-- An event comes for every line of the target, and for every call and return,
-- those of the C functions that a target calls for each byte of its input among
-- them (`string.byte`): what is done here is most of what an input costs.
hook = function(event, line)
  if event == "line" then
    -- These come only while a target chunk runs.
    local block = cur_blocks[line] or new_block(line)
    local idx = cov_prev ~ block
    cov_prev = block >> 1
    if cov[idx] then
      quiet = quiet + 1
      if quiet == QUIET_LIMIT then pause() end
    else
      cov[idx] = true
      new_edges[#new_edges + 1] = idx
      quiet = 0
    end
    return
  end
  if event == "return" and stack_holds then
    if depth == 0 then return end
    depth = depth - 1
    local fn = fns[depth]
    if fn ~= cur_fn and ids[depth] ~= C_FUNCTION then switch_to(ids[depth], fn) end
    return
  end
  if event == "count" then
    paused_fn, quiet = nil, 0
    if cur_id then
      mask = "crl"
      sethook(hook, mask)
    end
    return
  end
  -- On a return, the function that runs next is the caller (level 3). Only the
  -- function is asked for: what it is ("S", which builds its source and short
  -- source strings each time) is asked once a function.
  local info = getinfo(event == "return" and 3 or 2, "f")
  if not info then return end
  local fn = info.func
  local id = fn_chunk[fn]
  if id == nil then
    local what = getinfo(fn, "S")
    id = what.what == "C" and C_FUNCTION or chunk_of(what.source)
    fn_chunk[fn] = id
  end
  if stack_holds then
    if event == "call" then depth = depth + 1 end
    fns[depth], ids[depth] = fn, id
  end
  if id == C_FUNCTION then
    -- A C function has no lines: calling one changes nothing.
    if event ~= "return" then
      stack_holds = stack_holds and catches_none[fn]
      return
    end
    id = false
  end
  switch_to(id, fn)
end

-- Lua looks up the line of each instruction of the hook as well, to find that
-- it has no event for it: most of the hook's time, unless it has no lines.
do
  local with_lines = hook
  hook = load(string.dump(with_lines, true))
  local upvalue = 1
  while debug.getupvalue(with_lines, upvalue) do
    debug.upvaluejoin(hook, upvalue, with_lines, upvalue)
    upvalue = upvalue + 1
  end
end

local function hook_on()
  mask, quiet, paused_fn = "", 0, nil
  fns, ids, depth, stack_holds = {}, {}, 0, true
  switch_to(false, nil)
end
local function hook_off() sethook(); mask = "" end

-- The map's file, opened once: the engine reads the one file for as long as
-- this process runs. The processes of a run share it, so each writes only the
-- edges it hit, and each of them once.
local cov_file = nil

local function open_cov()
  local path = os.getenv("BHF_COV_SHM")
  if not path or path == "" then return end
  cov_file = io.open(path, "r+b") or io.open(path, "w+b")
  if not cov_file then return end
  -- A byte that is read is the file's, not one the C library has kept of it.
  cov_file:setvbuf("no")
  if cov_file:seek("end") < COV_BITS then
    cov_file:seek("set", COV_BITS - 1)
    cov_file:write("\0")
  end
end

-- Before an input: when the engine has cleared the file, to see what this input
-- hits, no edge is in it any more.
local function begin_cov()
  cov_prev = 0
  if not written then return end
  cov_file:seek("set", written)
  if cov_file:read(1) == "\0" then cov, new_edges = {}, {} end
end

local function flush_cov()
  if #new_edges == 0 then return end
  if not cov_file then open_cov() end
  if not cov_file then return end
  for _, idx in ipairs(new_edges) do
    cov_file:seek("set", idx)
    cov_file:write("\1")
    written = idx
  end
  new_edges = {}
end

local function dump_covered()
  local path = os.getenv("BHF_COVERED_LINES")
  if not path or path == "" then return end
  local n = 0
  for _ in pairs(covered) do n = n + 1 end
  if n == covered_dumped then return end
  local keys, listed = {}, {}
  for key in pairs(covered) do
    local line = chunk_path[key // LINE_IDS] .. ":" .. (key % LINE_IDS)
    keys[#keys + 1] = line
    listed[line] = true
  end
  -- A process that runs one input (the engine's re-run of a queue entry in a
  -- process of its own, a replay) adds its lines to the ones already listed;
  -- it used to replace the list, so that a campaign's list ended as the few
  -- lines of whichever re-run wrote last.
  if not os.getenv("BHF_FRAMED") then
    local old = io.open(path, "r")
    if old then
      for line in old:lines() do
        if line ~= "" and not listed[line] then
          keys[#keys + 1] = line
          listed[line] = true
        end
      end
      old:close()
    end
  end
  table.sort(keys)
  local f = io.open(path .. ".tmp", "w")
  if not f then return end
  f:write(table.concat(keys, "\n"))
  f:close()
  os.rename(path .. ".tmp", path)
  covered_dumped = n
end

-- ---- Finding classification (FP-avoidant, like the Ruby/Python/Perl lanes). ----
-- Only high-confidence bug-class errors are findings; Lua's normal input-rejection
-- errors ("attempt to index a nil value", "bad argument", "attempt to call") are
-- suppressed. `msg` is the error value stringified.
local function bug_cwe(msg)
  msg = tostring(msg)
  local lower = msg:lower()
  -- A target-namespaced error object (rare in Lua) is a declared rejection.
  if TARGET_MODULE ~= "" and lower:find(TARGET_MODULE:lower(), 1, true) and lower:find("reject") then
    return nil
  end
  if lower:find("stack overflow", 1, true) then return "CWE-674" end
  if lower:find("not enough memory", 1, true) or lower:find("out of memory", 1, true) then
    return "CWE-789"
  end
  -- Lua 5.4 integer divide/modulo by zero: "attempt to perform 'n//0'" / "'n%%0'".
  if lower:find("'n//0'", 1, true) or lower:find("'n%%0'", 1, true)
      or lower:find("divide by zero", 1, true) then
    return "CWE-369"
  end
  if lower:find("assert", 1, true) or lower:find("unreachable", 1, true)
      or lower:find("invariant", 1, true) or lower:find("should not happen", 1, true) then
    return "CWE-617"
  end
  return nil -- generic Lua error = normal input rejection, suppressed
end

local control -- fd 1 handle, saved before stdout redirect

-- The target frames at the last error, innermost first, as
-- `function @ file:line` (at most 5): the error handler records them before
-- the stack unwinds.
local error_frames = {}

local function capture_frames(err)
  hook_off()
  local frames = {}
  for level = 2, 64 do
    local info = getinfo(level, "Sln")
    if not info then break end
    if chunk_of(info.source) and info.currentline and info.currentline > 0 then
      frames[#frames + 1] = (info.name or "?") .. " @ " .. info.source:sub(2) .. ":" .. info.currentline
      if #frames >= 5 then break end
    end
  end
  error_frames = frames
  return err
end

local function report_finding(cwe, msg)
  msg = tostring(msg):gsub("%s+", " "):gsub("^%s+", ""):gsub("%s+$", "")
  io.stderr:write("== bhf lua finding: " .. cwe .. ": " .. msg .. "\n")
  for _, frame in ipairs(error_frames) do
    io.stderr:write("== bhf frame: " .. frame .. "\n")
  end
  os.exit(FINDING_HALT)
end

local run_one -- the generated harness entry (dofile'd below)

-- How many of the first STATS_WINDOW inputs ended in a nil-value error, which
-- bhf reads back (`lua_nil_errors.json` beside the harness): when nearly all
-- do, the harness is calling the target without the object or state it needs.
local STATS_WINDOW = 1000
local stats_runs, stats_nil_errors, stats_written = 0, 0, false

local function is_nil_error(err)
  local msg = tostring(err)
  return msg:find("a nil value", 1, true) ~= nil or msg:find("compare nil", 1, true) ~= nil
end

local function write_stats()
  -- Only the fuzz loop's own count: a later replay of one input must not
  -- overwrite it.
  if stats_written or stats_runs == 0 or not os.getenv("BHF_FRAMED") then return end
  local harness = os.getenv("BHF_HARNESS") or ""
  local dir = harness:match("^(.*)[/\\]") or "."
  local f = io.open(dir .. "/lua_nil_errors.json", "w")
  if not f then return end
  f:write(string.format('{"executions": %d, "nil_errors": %d}\n', stats_runs, stats_nil_errors))
  f:close()
  stats_written = stats_runs >= STATS_WINDOW
end

-- In bhf's re-run of an input that hung, print the frames the target is
-- running once the run's CPU time reaches BHF_HANG_REPORT_MS, then halt: bhf
-- keys the hang finding on them. Lua answers no signal, so a count hook keeps
-- the time. The re-run needs no coverage, so the line hook stays off: its cost
-- can make a deep recursion outlast the timeout where it would overflow the
-- stack, which the re-run then reports.
local HANG_WATCH_COUNT = 10000
local hang_after = tonumber(os.getenv("BHF_HANG_REPORT_MS") or "")

local function hang_watchdog()
  if os.clock() * 1000 < hang_after then return end
  sethook()
  io.stderr:write("== bhf hang: lua\n")
  local shown = 0
  for level = 2, 200 do
    local info = getinfo(level, "Sln")
    if not info then break end
    if chunk_of(info.source) and info.currentline and info.currentline > 0 then
      -- A tail-called function has no name: name it where it is defined, as
      -- Lua's traceback does.
      local name = info.name or ("function <" .. info.short_src .. ":" .. info.linedefined .. ">")
      io.stderr:write("== bhf frame: " .. name .. " @ "
        .. info.source:sub(2) .. ":" .. info.currentline .. "\n")
      shown = shown + 1
      if shown >= 5 then break end
    end
  end
  os.exit(FINDING_HALT)
end

-- When bhf preloads the runtrace shim (#301), the shim has to know the input
-- that runs: it cannot see this process's bytes otherwise, so a sink the target
-- reached could not be traced back to them. It makes a file in memory for them
-- and names its descriptor in BHF_SHIM_INPUT_FD. The file begins with the number
-- of the current input. At 16 MiB it has the last input with an even number, at
-- 32 MiB the last one with an odd number, each after its length. The number is
-- written last, so that it never names an input that is only half there.
local SHIM_INPUT_ROOM = 16 << 20
local pack, substring = string.pack, string.sub
local shim_input = nil
local shim_inputs = 0
if os.getenv("BHF_SHIM_INPUT_FD") then
  shim_input = io.open("/proc/self/fd/" .. os.getenv("BHF_SHIM_INPUT_FD"), "r+b")
  if shim_input then shim_input:setvbuf("no") end
end

-- A shim that makes no such file reads the input from one on disk: one per
-- process, since bhf runs fresh processes beside this one. Lua has no getpid,
-- so the pid is /proc/self/stat's first field.
local shim_input_file = nil
do
  local base = os.getenv("BHF_SHIM_INPUT_FILE")
  if not shim_input and base and base ~= "" then
    local stat = io.open("/proc/self/stat", "r")
    local pid = stat and stat:read("n")
    if stat then stat:close() end
    if pid then shim_input_file = base .. "." .. string.format("%d", pid) end
  end
end

local function publish_input(data)
  if shim_input then
    shim_inputs = shim_inputs + 1
    shim_input:seek("set", (1 + shim_inputs % 2) * SHIM_INPUT_ROOM)
    shim_input:write(pack("=s8", substring(data, 1, SHIM_INPUT_ROOM - 8)))
    shim_input:seek("set", 0)
    shim_input:write(pack("=I8", shim_inputs))
    return
  end
  if not shim_input_file then return end
  local f = io.open(shim_input_file, "wb")
  if f then
    f:write(data)
    f:close()
  end
end

local function remove_published_input()
  if shim_input_file then os.remove(shim_input_file) end
end

-- The hook starts inside of the call that catches the target's errors, which it
-- would take for one of the target's own.
local function run_covered(data)
  hook_on()
  run_one(data)
end

local function run_input(data)
  begin_cov()
  publish_input(data)
  if hang_after then sethook(hang_watchdog, "", HANG_WATCH_COUNT) end
  local ok, err = xpcall(hang_after and run_one or run_covered, capture_frames, data)
  -- Formatting the error runs no target code worth tracing.
  hook_off()
  if stats_runs < STATS_WINDOW then
    stats_runs = stats_runs + 1
    if not ok and is_nil_error(err) then stats_nil_errors = stats_nil_errors + 1 end
    if stats_runs == STATS_WINDOW then write_stats() end
  end
  if not ok then
    local cwe = bug_cwe(err)
    if cwe then
      write_stats()
      report_finding(cwe, err)
    end
  end
end

local function read_exact(n)
  local buf = {}
  local got = 0
  while got < n do
    local chunk = io.stdin:read(n - got)
    if not chunk or #chunk == 0 then return nil end
    buf[#buf + 1] = chunk
    got = got + #chunk
  end
  return table.concat(buf)
end

-- ---- Load the target harness (returns bhf_run_one). ----
local harness = os.getenv("BHF_HARNESS") or error("BHF_HARNESS unset")
own_sources["@" .. harness] = true
own_sources[getinfo(1, "S").source] = true
-- Load the harness (and the target it loads) with the hook on, so the
-- target's top-level code is covered as before.
hook_on()
run_one = assert(dofile(harness), "harness did not return a run_one function")
hook_off()

-- Lua cannot switch its stdin to binary mode, and on Windows it reads in
-- text mode (CR LF becomes LF, a Ctrl-Z ends the stream). There the launcher
-- sets BHF_TEXT_FRAMES, and the ready byte "H" asks the engine for hex
-- frames: the length in eight hex digits, then two per byte.
local text_frames = os.getenv("BHF_TEXT_FRAMES") == "1"

local function from_hex(digits)
  return (digits:gsub("%x%x", function(pair) return string.char(tonumber(pair, 16)) end))
end

if os.getenv("BHF_FRAMED") then
  -- Save the control pipe (fd 1) then redirect stdout/print to the null
  -- device so the target's output can't corrupt the sync stream (#427).
  control = io.stdout
  control:setvbuf("no")
  local devnull = io.open("/dev/null", "w") or io.open("NUL", "w")
  if devnull then
    io.output(devnull)
    io.stdout = devnull
  end
  _G.print = function() end
  io.stdin:setvbuf("no")
  control:write(text_frames and "H" or "\1") -- ready byte
  local count = 0
  while true do
    local hdr = read_exact(text_frames and 8 or 4)
    if not hdr then break end
    local n
    if text_frames then
      n = tonumber(hdr, 16)
      if not n then break end
    else
      n = string.unpack("<I4", hdr)
    end
    local data = n > 0 and read_exact(text_frames and 2 * n or n) or ""
    if not data then break end
    if text_frames then data = from_hex(data) end
    run_input(data)
    flush_cov()
    control:write("\1") -- sync byte
    count = count + 1
    -- Exponentially spaced early checkpoints keep short campaigns from losing
    -- all line evidence before the old 512-input checkpoint.
    if (count & (count - 1)) == 0 or (count & 0x1FF) == 0 then
      dump_covered()
      write_stats()
    end
  end
else
  local data
  local arg1 = arg and arg[1]
  if arg1 then
    local f = io.open(arg1, "rb")
    if f then data = f:read("a"); f:close() end
  end
  data = data or io.stdin:read("a") or ""
  run_input(data)
  flush_cov()
end
remove_published_input()
dump_covered()
write_stats()
