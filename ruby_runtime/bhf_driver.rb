# SPDX-License-Identifier: Apache-2.0
# bhf Ruby fork-server driver. A TracePoint(:line) records edge coverage into the
# shared BHF_COV_SHM map. Speaks the BHF_FRAMED protocol (matches
# c_runtime/bhf_driver.c and the Perl driver): fd 1 control pipe, fd 0 input pipe
# ({u32 LE len, bytes}). A finding raises -> stderr marker + exit 86 (no sync byte);
# an expected rejection (input validation / a library's own exception class) is
# swallowed. No third-party fuzzer.

FINDING_HALT = 86
# The declared-rejection namespace: an exception whose class is defined in the
# target's own top module (e.g. Toml::ParseError) is that library's rejection, not a
# bhf finding (the Ada/Java/Perl "declared exception" principle).
TARGET_MODULE = ENV['BHF_TARGET_MODULE'].to_s
EXPECTED = (ENV['BHF_EXPECTED_EXCEPTIONS'] || '').split(',').reject(&:empty?)

# ---- Coverage: a TracePoint(:line) folded into a 64KB AFL-style edge bitmap. ----
COV_BITS = 1 << 16
COV_MASK = COV_BITS - 1
$cov_map = ("\0".b * COV_BITS)
$cov_prev = 0
$cov_prefix = ENV['BHF_TRACE_PREFIX'].to_s
$covered = {}
$covered_dumped = 0

def bhf_fnv(str, line)
  h = 0x811c9dc5
  str.each_byte { |c| h = ((h ^ c) * 0x01000193) & 0xFFFFFFFF }
  h = ((h ^ (line & 0xFF)) * 0x01000193) & 0xFFFFFFFF
  h = ((h ^ ((line >> 8) & 0xFF)) * 0x01000193) & 0xFFFFFFFF
  h & COV_MASK
end

# The block id of each line that has run, by file: a line is hashed, and noted
# as covered, the first time it runs, not on every line event (a loop over the
# input's bytes is a line event or more a byte, and hashing the path each time
# was most of what an execution cost). Only a traced file is kept: evaluated
# code can be given any name, and so any number of them.
$cov_files = {}

# One line event: the edge from the line before it. In the block itself: a
# method call for every line is a twentieth of an execution. The file is most
# often that of the event before, whose path is the same object then.
cov_path = cov_lines = nil
COV_TP = TracePoint.new(:line) do |tp|
  path = tp.path
  unless path.equal?(cov_path)
    cov_path = path
    cov_lines = $cov_files[path]
    if cov_lines.nil? && ($cov_prefix.empty? || path.start_with?($cov_prefix))
      cov_lines = $cov_files[path] = {}
    end
  end
  next if cov_lines.nil?

  lineno = tp.lineno
  block = cov_lines[lineno]
  if block.nil?
    block = cov_lines[lineno] = bhf_fnv(path, lineno)
    $covered["#{path}:#{lineno}"] = true
  end
  idx = $cov_prev ^ block
  $cov_prev = block >> 1
  next if $cov_map.getbyte(idx) != 0

  $cov_map.setbyte(idx, 1)
  $cov_new << idx
end

# The map's file, opened once: the engine reads the one file for as long as
# this process runs. The processes of a run share it, so each writes only the
# edges it hit, and each of them once.
$cov_file = nil
# The edges that are not in the file yet, and one that this process put there.
$cov_new = []
$cov_written = nil

# Before an input: when the engine has cleared the file, to see what this input
# hits, no edge is in it any more.
def bhf_begin_cov
  $cov_prev = 0
  return if $cov_written.nil?
  $cov_file.sysseek($cov_written)
  return if $cov_file.sysread(1) != "\0"
  $cov_map = "\0".b * COV_BITS
  $cov_new.clear
rescue SystemCallError, IOError
  nil
end

def bhf_open_cov
  path = ENV['BHF_COV_SHM']
  return if path.nil? || path.empty?
  $cov_file = File.open(path, File::RDWR | File::CREAT)
  $cov_file.binmode
  $cov_file.truncate(COV_BITS) if $cov_file.size < COV_BITS
end

def bhf_flush_cov
  return if $cov_new.empty?
  bhf_open_cov if $cov_file.nil?
  return if $cov_file.nil?
  $cov_new.each do |idx|
    $cov_file.sysseek(idx)
    $cov_file.syswrite($cov_map.byteslice(idx, 1))
  end
  $cov_written = $cov_new.last
  $cov_new.clear
rescue SystemCallError, IOError
  # best-effort: the file is opened again for the next input
  $cov_file = $cov_written = nil
end

def bhf_dump_covered
  path = ENV['BHF_COVERED_LINES']
  return if path.nil? || path.empty?
  n = $covered.size
  return if n == $covered_dumped
  begin
    # As bytes: a path is listed as it is spelled, whatever the locale makes
    # of it.
    lines = $covered.keys.map(&:b)
    # A process that runs one input (the engine's re-run of a queue entry in a
    # process of its own, a replay) adds its lines to the ones already listed;
    # it used to replace the list, so that a campaign's list ended as the few
    # lines of whichever re-run wrote last.
    if !ENV.key?('BHF_FRAMED') && File.file?(path)
      lines |= File.binread(path).split("\n".b).reject(&:empty?)
    end
    File.binwrite("#{path}.tmp", lines.sort.join("\n".b))
    File.rename("#{path}.tmp", path)
    $covered_dumped = n
  rescue StandardError
    # best-effort
  end
end

# ---- Finding classification (FP-avoidant, like the Python/Perl/JS lanes). ----
# Only high-confidence bug-class exceptions are findings; Ruby's normal input-
# rejection errors (ArgumentError/TypeError/KeyError/IndexError/NoMethodError/...) are
# suppressed. This lane has no behavioral sink oracles yet (the runtrace shim is
# not loaded into ruby), so an injection that raises nothing is not reported.
def bhf_bug_cwe(err)
  case err
  when ZeroDivisionError then 'CWE-369'
  when SystemStackError then 'CWE-674' # unbounded recursion / stack exhaustion
  when NoMemoryError then 'CWE-789'    # uncontrolled memory allocation
  else
    msg = err.message.to_s
    if err.is_a?(RuntimeError) &&
       msg =~ /\b(assert(ion)?|invariant|unreachable|internal error|should (never|not) (happen|be reached|occur)|impossible|bug|corrupt)\b/i
      'CWE-617'
    end
  end
end

def bhf_report_finding(cwe, msg, err = nil)
  msg = msg.to_s.gsub(/\s+/, ' ').strip
  # Marker mirrors the Perl/Python/JVM drivers; the engine's parse_ruby_finding maps
  # the CWE token to a BHF rule.
  $stderr.puts "== bhf ruby finding: #{cwe}: #{msg}"
  bhf_target_frames(err).each { |frame| $stderr.puts "== bhf frame: #{frame}" } if err
  $stderr.flush
  exit(FINDING_HALT)
end

# The target's frames of err, innermost first, as `function @ file:line` (at most
# 5), without this driver's and the harness's own frames. A SystemStackError's
# backtrace is the deep end of the recursion, which is the target's.
def bhf_target_frames(err)
  frames = bhf_location_frames(err.backtrace_locations || [])
  if frames.empty?
    skip = bhf_own_paths
    (err.backtrace || []).each do |line|
      m = line.match(/\A(.+):(\d+):in [`'](.+)'\z/) or next
      next if skip.include?(File.expand_path(m[1]))
      frames << "#{m[3]} @ #{m[1]}:#{m[2]}"
      break if frames.size >= 5
    end
  end
  frames
end

def bhf_own_paths
  [File.expand_path(__FILE__), File.expand_path(ENV['BHF_HARNESS'].to_s)]
end

# `function @ file:line` of the target's frames among `locations` (at most 5).
def bhf_location_frames(locations)
  skip = bhf_own_paths
  frames = []
  locations.each_with_index do |loc, i|
    path = loc.absolute_path || loc.path
    next if path.nil? || path.start_with?('<internal:') || skip.include?(File.expand_path(path))
    # A C method (`Integer#/`) is reported at the line that called it, which
    # the next frame names too: that frame's method is the target's.
    caller_frame = locations[i + 1]
    next if caller_frame && caller_frame.lineno == loc.lineno &&
            (caller_frame.absolute_path || caller_frame.path) == path
    frames << "#{loc.label} @ #{path}:#{loc.lineno}"
    break if frames.size >= 5
  end
  frames
end

# In bhf's re-run of an input that hung, print the frames the target is
# running once the run reaches BHF_HANG_REPORT_MS, then halt: bhf keys the hang
# finding on them. A watchdog thread keeps the time; Ruby switches threads
# while the target loops, so it reads the main thread's stack where it loops.
def bhf_arm_hang_report
  after = Integer(ENV['BHF_HANG_REPORT_MS'] || '', exception: false)
  return unless after&.positive?
  main = Thread.current
  started = Process.clock_gettime(Process::CLOCK_MONOTONIC) - bhf_process_age
  watchdog = Thread.new do
    left = started + after / 1000.0 - Process.clock_gettime(Process::CLOCK_MONOTONIC)
    sleep(left) if left.positive?
    frames = bhf_location_frames(main.backtrace_locations || [])
    lines = ['== bhf hang: ruby'] + frames.map { |frame| "== bhf frame: #{frame}" }
    $stderr.write(lines.join("\n") + "\n")
    $stderr.flush
    exit!(FINDING_HALT)
  end
  watchdog.report_on_exception = false
end

# Seconds this process has run, so the watchdog counts from its start.
def bhf_process_age
  Process.clock_gettime(Process::CLOCK_PROCESS_CPUTIME_ID)
rescue StandardError
  0.0
end

def bhf_handle_error(err)
  cls = err.class.name.to_s
  # A blessed exception from the target's own module is a declared rejection.
  return if !TARGET_MODULE.empty? && cls.start_with?("#{TARGET_MODULE}::")
  return if EXPECTED.any? { |x| !x.empty? && err.message.to_s.include?(x) }
  cwe = bhf_bug_cwe(err)
  bhf_report_finding(cwe, "#{cls}: #{err.message}", err) if cwe
end

# When bhf preloads the runtrace shim (#301), the shim has to know the input
# that runs: it cannot see this process's bytes otherwise, so a sink the target
# reached could not be traced back to them. It makes a file in memory for them
# and names its descriptor in BHF_SHIM_INPUT_FD. The file begins with the number
# of the current input. At 16 MiB it has the last input with an even number, at
# 32 MiB the last one with an odd number, each after its length. The number is
# written last, so that it never names an input that is only half there.
BHF_SHIM_INPUT_ROOM = 16 << 20
BHF_SHIM_INPUT =
  begin
    fd = ENV['BHF_SHIM_INPUT_FD'] and IO.for_fd(Integer(fd), 'r+b', autoclose: false)
  rescue ArgumentError, SystemCallError
    nil
  end
$bhf_shim_inputs = 0

# A shim that makes no such file reads the input from one on disk: one per
# process, since bhf runs fresh processes beside this one; removed at exit.
BHF_SHIM_INPUT_FILE =
  if BHF_SHIM_INPUT.nil? && !ENV['BHF_SHIM_INPUT_FILE'].to_s.empty?
    "#{ENV['BHF_SHIM_INPUT_FILE']}.#{Process.pid}"
  end
BHF_SHIM_INPUT_PID = Process.pid
if BHF_SHIM_INPUT_FILE
  at_exit do
    begin
      File.unlink(BHF_SHIM_INPUT_FILE) if Process.pid == BHF_SHIM_INPUT_PID
    rescue SystemCallError
      nil
    end
  end
end

def bhf_publish_input(data)
  if BHF_SHIM_INPUT
    $bhf_shim_inputs += 1
    data = data.byteslice(0, BHF_SHIM_INPUT_ROOM - 8)
    place = (1 + $bhf_shim_inputs % 2) * BHF_SHIM_INPUT_ROOM
    BHF_SHIM_INPUT.pwrite([data.bytesize].pack('Q') << data, place)
    BHF_SHIM_INPUT.pwrite([$bhf_shim_inputs].pack('Q'), 0)
  elsif BHF_SHIM_INPUT_FILE
    File.binwrite(BHF_SHIM_INPUT_FILE, data)
  end
rescue SystemCallError
  nil
end

def bhf_run_input(data)
  bhf_begin_cov
  bhf_publish_input(data)
  begin
    bhf_run_one(data)
  rescue SystemExit, SignalException
    raise
  rescue Exception => e
    bhf_handle_error(e)
  end
end

def bhf_read_exact(io, n)
  buf = ''.b
  while buf.bytesize < n
    chunk = io.read(n - buf.bytesize)
    return nil if chunk.nil? || chunk.empty?
    buf << chunk
  end
  buf
end

# ---- Load the target harness (defines bhf_run_one). ----
harness = ENV['BHF_HARNESS'] or abort 'BHF_HARNESS unset'
require harness

$stdin.binmode
COV_TP.enable

if ENV.key?('BHF_FRAMED')
  # Save the control pipe (fd 1) then redirect $stdout to /dev/null so the target's
  # prints can't corrupt the sync stream (#427).
  ctl = $stdout.dup
  ctl.binmode
  ctl.sync = true
  $stdout.reopen(File.open(File::NULL, 'w'))
  ctl.write("\x01") # ready byte
  count = 0
  loop do
    hdr = bhf_read_exact($stdin, 4)
    break if hdr.nil?
    n = hdr.unpack1('V')
    data = n > 0 ? bhf_read_exact($stdin, n) : ''.b
    break if data.nil?
    bhf_run_input(data)
    bhf_flush_cov
    ctl.write("\x01") # sync byte
    count += 1
    # Exponentially spaced early checkpoints keep short campaigns from losing
    # all line evidence before the old 512-input checkpoint.
    bhf_dump_covered if (count & (count - 1)).zero? || (count & 0x1FF).zero?
  end
else
  bhf_arm_hang_report
  data =
    if ARGV[0] && File.file?(ARGV[0])
      File.binread(ARGV[0])
    else
      $stdin.read
    end
  bhf_run_input(data || ''.b)
  bhf_flush_cov
end
bhf_dump_covered
