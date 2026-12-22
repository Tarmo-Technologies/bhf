# SPDX-License-Identifier: Apache-2.0
package Devel::BhfCov;
use strict; use warnings;
our $COV_BITS = 1 << 16;
our $MASK = $COV_BITS - 1;
my $map = "\0" x $COV_BITS;
my $prev = 0;
my $prefix = $ENV{BHF_TRACE_PREFIX} // '';
# Covered "file:line" set for negative fuzz-confirmation (see bhf_cov.py).
my %covered;
my $covered_dumped = 0;
sub _fnv {
    my ($s, $line) = @_;
    my $h = 0x811c9dc5;
    for my $c (unpack 'C*', $s) { $h = (($h ^ $c) * 0x01000193) & 0xFFFFFFFF; }
    $h = (($h ^ ($line & 0xFF)) * 0x01000193) & 0xFFFFFFFF;
    $h = (($h ^ (($line >> 8) & 0xFF)) * 0x01000193) & 0xFFFFFFFF;
    return $h & $MASK;
}
# The block id of each line that has run, by file: a line is hashed, and noted
# as covered, the first time it runs, not at every statement (a loop over the
# input's bytes is a statement or more a byte, and hashing the path each time
# was most of what an execution cost). Only a traced file is kept: a target
# that evals strings names a new "file" for each (`(eval 12)`), without end.
my %files;
sub record {
    my ($file, $line) = @_;
    my $lines = $files{$file};
    if (!defined $lines) {
        return if length($prefix) && index($file, $prefix) != 0;
        $lines = $files{$file} = {};
    }
    my $block = $lines->{$line};
    if (!defined $block) {
        $block = $lines->{$line} = _fnv($file, $line);
        $covered{"$file:$line"} = 1;
    }
    my $idx = ($prev ^ $block) & $MASK;
    my $v = vec($map, $idx, 8);
    vec($map, $idx, 8) = $v + 1 if $v != 0xFF;
    $prev = $block >> 1;
}
sub reset_prev { $prev = 0; }
# How many files' lines are kept (the traced ones that have run).
sub files_kept { return scalar keys %files; }
sub dump_covered_lines {
    my $path = $ENV{BHF_COVERED_LINES} or return;
    my $n = scalar keys %covered;
    return if $n == $covered_dumped;
    my %lines = %covered;
    # A process that runs one input (the engine's re-run of a queue entry in a
    # process of its own, a replay) adds its lines to the ones already listed;
    # it used to replace the list, so that a campaign's list ended as the few
    # lines of whichever re-run wrote last.
    if (!defined $ENV{BHF_FRAMED} && open(my $old, '<', $path)) {
        while (my $listed = <$old>) {
            chomp $listed;
            $lines{$listed} = 1 if length $listed;
        }
        close($old);
    }
    my $fh;
    open($fh, '>', "$path.tmp") or return;
    print $fh join("\n", sort keys %lines);
    close($fh);
    rename("$path.tmp", $path);
    $covered_dumped = $n;
}
# The map's file, opened once: the engine reads the one file for as long as
# this process runs, and opening and closing it for every input was half of
# what a flush cost.
my $map_fh;
sub flush {
    if (!defined $map_fh) {
        my $path = $ENV{BHF_COV_SHM} or return;
        my $fh;
        open($fh, '+<', $path) or open($fh, '>', $path) or return;
        binmode $fh;
        $map_fh = $fh;
    }
    sysseek($map_fh, 0, 0); syswrite($map_fh, $map);
}
package DB;
sub DB {
    my ($pkg, $file, $line) = caller;
    Devel::BhfCov::record($file, $line);
}
sub sub { no strict 'refs'; &$DB::sub }
1;
