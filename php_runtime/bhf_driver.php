<?php
// SPDX-License-Identifier: Apache-2.0
// bhf PHP fork-server driver. The pcov extension records per-line coverage into
// the shared BHF_COV_SHM map. Speaks the BHF_FRAMED protocol (matches
// c_runtime/bhf_driver.c and the Ruby/Lua/Perl drivers): fd 1 control pipe, fd 0
// input pipe ({u32 LE len, bytes}). A finding throws a bug-class Throwable -> stderr
// marker + exit 86 (no sync byte); an expected rejection (TypeError/ValueError, a
// library's own exception) is swallowed. No third-party fuzzer.

const FINDING_HALT = 86;
$TARGET_NS = getenv('BHF_TARGET_NS') ?: '';

// ---- Coverage: pcov per-input line hits folded into a 64KB block bitmap. ----
const COV_BITS = 1 << 16;
const COV_MASK = COV_BITS - 1;
$cov = str_repeat("\0", COV_BITS);          // 64KB image (bytes only grow)
$cov_prefix = getenv('BHF_TRACE_PREFIX') ?: '';
$covered = [];
$covered_dumped = 0;
$have_pcov = function_exists('\\pcov\\start');

function bhf_fnv(string $s, int $line): int {
    $h = 0x811c9dc5;
    $n = strlen($s);
    for ($k = 0; $k < $n; $k++) {
        $h = (($h ^ ord($s[$k])) * 0x01000193) & 0xFFFFFFFF;
    }
    $h = (($h ^ ($line & 0xFF)) * 0x01000193) & 0xFFFFFFFF;
    $h = (($h ^ (($line >> 8) & 0xFF)) * 0x01000193) & 0xFFFFFFFF;
    return $h & COV_MASK;
}

// The map index of each line that has run, by file: a line is hashed, and
// noted as covered, the first time it runs, not after every input (hashing the
// path of every line that ran was most of what an execution cost). `false` for
// a file outside the traced prefix.
$cov_files = [];

// Fold what pcov collected for one input (file => line => hits) into the map.
function bhf_fold_lines(array $data): void {
    global $cov, $cov_new, $cov_prefix, $cov_files, $covered;
    foreach ($data as $file => $lines) {
        if (!isset($cov_files[$file])) {
            $cov_files[$file] =
                ($cov_prefix !== '' && strncmp($file, $cov_prefix, strlen($cov_prefix)) !== 0)
                ? false : [];
        }
        if ($cov_files[$file] === false) continue;
        foreach ($lines as $line => $hit) {
            // pcov lists every executable line of a loaded file, -1 for one that
            // did not run; only a line that ran is coverage.
            if ($hit <= 0) continue;
            $idx = $cov_files[$file][$line] ?? null;
            if ($idx === null) {
                $idx = bhf_fnv($file, (int)$line);
                $cov_files[$file][$line] = $idx;
                $covered["$file:$line"] = true;
            }
            $v = ord($cov[$idx]);
            if ($v === 0) $cov_new[] = $idx;
            if ($v < 0xFF) $cov[$idx] = chr($v + 1);
        }
    }
}

function bhf_fold_coverage(): void {
    global $have_pcov;
    if (!$have_pcov) return;
    bhf_fold_lines(\pcov\collect());
    \pcov\clear();
}

// The map's file, opened once: the engine reads the one file for as long as
// this process runs. The processes of a run share it, so each writes only the
// edges it hit, and each of them once.
$cov_file = null;
// The edges that are not in the file yet, and one that this process put there.
$cov_new = [];
$cov_written = null;

// Before an input: when the engine has cleared the file, to see what this input
// hits, no edge is in it any more.
function bhf_begin_cov(): void {
    global $cov, $cov_file, $cov_new, $cov_written;
    if ($cov_written === null) return;
    fseek($cov_file, $cov_written);
    if (fread($cov_file, 1) !== "\0") return;
    $cov = str_repeat("\0", COV_BITS);
    $cov_new = [];
}

function bhf_open_cov(): void {
    global $cov_file;
    $path = getenv('BHF_COV_SHM');
    $file = $path ? @fopen($path, 'c+b') : false;
    if (!$file) return;
    // A byte that is read is the file's, not one PHP has kept of it.
    stream_set_read_buffer($file, 0);
    if (fstat($file)['size'] < COV_BITS) ftruncate($file, COV_BITS);
    $cov_file = $file;
}

function bhf_flush_cov(): void {
    global $cov, $cov_file, $cov_new, $cov_written;
    if (!$cov_new) return;
    if ($cov_file === null) bhf_open_cov();
    if ($cov_file === null) return;
    foreach ($cov_new as $idx) {
        fseek($cov_file, $idx);
        fwrite($cov_file, $cov[$idx]);
        $cov_written = $idx;
    }
    fflush($cov_file);
    $cov_new = [];
}

function bhf_dump_covered(): void {
    global $covered, $covered_dumped;
    $path = getenv('BHF_COVERED_LINES');
    if (!$path) return;
    $n = count($covered);
    if ($n === $covered_dumped) return;
    $lines = $covered;
    // A process that runs one input (the engine's re-run of a queue entry in a
    // process of its own, a replay) adds its lines to the ones already listed;
    // it used to replace the list, so that a campaign's list ended as the few
    // lines of whichever re-run wrote last.
    if (getenv('BHF_FRAMED') === false && is_file($path)) {
        foreach (explode("\n", (string)@file_get_contents($path)) as $listed) {
            if ($listed !== '') $lines[$listed] = true;
        }
    }
    $keys = array_map('strval', array_keys($lines));
    sort($keys, SORT_STRING);
    if (@file_put_contents("$path.tmp", implode("\n", $keys)) !== false) {
        @rename("$path.tmp", $path);
        $covered_dumped = $n;
    }
}

// ---- Finding classification (FP-avoidant, like the Ruby/Lua/Perl lanes). ----
function bhf_bug_cwe(Throwable $e): ?string {
    global $TARGET_NS;
    $cls = get_class($e);
    // A target-namespaced exception is that library's declared rejection.
    if ($TARGET_NS !== '' && strncmp($cls, $TARGET_NS, strlen($TARGET_NS)) === 0) {
        return null;
    }
    if ($e instanceof \DivisionByZeroError) return 'CWE-369';
    if ($e instanceof \AssertionError) return 'CWE-617';
    $msg = strtolower($e->getMessage());
    if (str_contains($msg, 'allowed memory size') || str_contains($msg, 'out of memory')) {
        return 'CWE-789';
    }
    if (str_contains($msg, 'maximum function nesting') || str_contains($msg, 'stack overflow')) {
        return 'CWE-674';
    }
    // TypeError / ValueError / ArgumentCountError / generic Exception = normal PHP
    // input rejection -> suppressed.
    return null;
}

function bhf_report_finding(string $cwe, string $msg, ?Throwable $e = null): void {
    $msg = trim(preg_replace('/\s+/', ' ', $msg));
    fwrite(STDERR, "== bhf php finding: $cwe: $msg\n");
    if ($e !== null) {
        foreach (bhf_target_frames($e) as $frame) {
            fwrite(STDERR, "== bhf frame: $frame\n");
        }
    }
    exit(FINDING_HALT);
}

// The target's frames of $e, innermost first, as `function @ file:line` (at
// most 5): where it was thrown, then each call site, without this driver's and
// the harness's own frames.
function bhf_target_frames(Throwable $e): array {
    global $harness;
    $skip = [realpath(__FILE__) ?: __FILE__, realpath((string)$harness) ?: (string)$harness];
    $trace = $e->getTrace();
    // The function a location is in is the one the next trace entry called.
    $locations = [[$e->getFile(), $e->getLine()]];
    foreach ($trace as $call) {
        $locations[] = [$call['file'] ?? '', $call['line'] ?? 0];
    }
    $frames = [];
    foreach ($locations as $k => [$file, $line]) {
        if ($file === '' || in_array(realpath($file) ?: $file, $skip, true)) continue;
        $call = $trace[$k] ?? null;
        $function = $call === null
            ? '{main}'
            : (isset($call['class']) ? $call['class'] . $call['type'] : '') . $call['function'];
        $frames[] = "$function @ $file:$line";
        if (count($frames) >= 5) break;
    }
    return $frames;
}

$BHF_RUN_ONE = null; // the generated harness entry

// In bhf's re-run of an input that hung, print the frames the target is
// running once the run reaches BHF_HANG_REPORT_MS (rounded up to a second,
// pcntl_alarm's unit, within the time bhf leaves past it), then halt: bhf keys the hang finding on them. With
// async signals PHP runs SIGALRM's handler between opcodes, so a target
// looping in PHP is interrupted where it loops. Needs the pcntl extension.
function bhf_arm_hang_report(): void {
    $after = getenv('BHF_HANG_REPORT_MS');
    if ($after === false || !ctype_digit($after) || (int)$after <= 0) return;
    if (!function_exists('pcntl_signal') || !function_exists('pcntl_alarm')) return;
    pcntl_async_signals(true);
    pcntl_signal(SIGALRM, function () {
        $frames = bhf_target_frames(new Exception());
        fwrite(STDERR, "== bhf hang: php\n");
        foreach ($frames as $frame) {
            fwrite(STDERR, "== bhf frame: $frame\n");
        }
        exit(FINDING_HALT);
    });
    pcntl_alarm(max(1, intdiv((int)$after + 999, 1000)));
}

// When bhf preloads the runtrace shim (#301), the shim has to know the input
// that runs: it cannot see this process's bytes otherwise, so a sink the target
// reached could not be traced back to them. It makes a file in memory for them
// and names its descriptor in BHF_SHIM_INPUT_FD. The file begins with the number
// of the current input. At 16 MiB it has the last input with an even number, at
// 32 MiB the last one with an odd number, each after its length. The number is
// written last, so that it never names an input that is only half there.
const BHF_SHIM_INPUT_ROOM = 16 << 20;
$BHF_SHIM_INPUT = getenv('BHF_SHIM_INPUT_FD') !== false
    ? @fopen('php://fd/' . getenv('BHF_SHIM_INPUT_FD'), 'r+b')
    : false;
$bhf_shim_inputs = 0;

// A shim that makes no such file reads the input from one on disk: one per
// process, since bhf runs fresh processes beside this one; removed at exit.
$BHF_SHIM_INPUT_FILE = !$BHF_SHIM_INPUT && (string)getenv('BHF_SHIM_INPUT_FILE') !== ''
    ? getenv('BHF_SHIM_INPUT_FILE') . '.' . getmypid()
    : null;
if ($BHF_SHIM_INPUT_FILE !== null) {
    $bhf_shim_input_pid = getmypid();
    register_shutdown_function(function () use ($bhf_shim_input_pid) {
        global $BHF_SHIM_INPUT_FILE;
        if (getmypid() === $bhf_shim_input_pid) @unlink($BHF_SHIM_INPUT_FILE);
    });
}

function bhf_publish_input(string $data): void {
    global $BHF_SHIM_INPUT, $BHF_SHIM_INPUT_FILE, $bhf_shim_inputs;
    if ($BHF_SHIM_INPUT) {
        $bhf_shim_inputs++;
        $data = substr($data, 0, BHF_SHIM_INPUT_ROOM - 8);
        fseek($BHF_SHIM_INPUT, (1 + $bhf_shim_inputs % 2) * BHF_SHIM_INPUT_ROOM);
        fwrite($BHF_SHIM_INPUT, pack('Q', strlen($data)) . $data);
        fseek($BHF_SHIM_INPUT, 0);
        fwrite($BHF_SHIM_INPUT, pack('Q', $bhf_shim_inputs));
    } elseif ($BHF_SHIM_INPUT_FILE !== null) {
        @file_put_contents($BHF_SHIM_INPUT_FILE, $data);
    }
}

function bhf_run_input(string $data): void {
    global $BHF_RUN_ONE, $have_pcov;
    bhf_begin_cov();
    bhf_publish_input($data);
    if ($have_pcov) \pcov\clear();
    ob_start();
    try {
        ($BHF_RUN_ONE)($data);
    } catch (\Throwable $e) {
        ob_end_clean();
        bhf_fold_coverage();
        $cwe = bhf_bug_cwe($e);
        if ($cwe !== null) {
            bhf_report_finding($cwe, get_class($e) . ': ' . $e->getMessage(), $e);
        }
        return;
    }
    ob_end_clean();
    bhf_fold_coverage();
}

function bhf_read_exact($stream, int $n): ?string {
    $buf = '';
    while (strlen($buf) < $n) {
        $chunk = fread($stream, $n - strlen($buf));
        if ($chunk === '' || $chunk === false) return null;
        $buf .= $chunk;
    }
    return $buf;
}

// ---- Load the target harness (returns bhf_run_one callable). ----
$harness = getenv('BHF_HARNESS');
if (!$harness) {
    fwrite(STDERR, "BHF_HARNESS unset\n");
    exit(1);
}
$BHF_RUN_ONE = require $harness;
if (!is_callable($BHF_RUN_ONE)) {
    fwrite(STDERR, "harness did not return a callable\n");
    exit(1);
}

if ($have_pcov) \pcov\start();

if (getenv('BHF_FRAMED') !== false) {
    $control = STDOUT; // fd 1 — sync stream (target echo captured by ob_start per run)
    fwrite($control, "\x01"); // ready byte
    fflush($control);
    $count = 0;
    while (true) {
        $hdr = bhf_read_exact(STDIN, 4);
        if ($hdr === null) break;
        $n = unpack('V', $hdr)[1];
        $data = $n > 0 ? bhf_read_exact(STDIN, $n) : '';
        if ($data === null) break;
        bhf_run_input($data);
        bhf_flush_cov();
        fwrite($control, "\x01"); // sync byte
        fflush($control);
        $count++;
        // Exponentially spaced early checkpoints keep short campaigns from
        // losing all line evidence before the old 512-input checkpoint.
        if (($count & ($count - 1)) === 0 || ($count & 0x1FF) === 0) {
            bhf_dump_covered();
        }
    }
} else {
    bhf_arm_hang_report();
    $data = '';
    if (isset($argv[1]) && is_file($argv[1])) {
        $data = file_get_contents($argv[1]);
    } else {
        $data = stream_get_contents(STDIN);
    }
    bhf_run_input($data === false ? '' : $data);
    bhf_flush_cov();
}
bhf_dump_covered();
