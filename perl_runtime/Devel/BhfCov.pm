# SPDX-License-Identifier: Apache-2.0
package Devel::BhfCov;
use strict; use warnings;
# Perl calls DB::DB for each statement (0x02, 0x20). It need not call DB::sub in
# place of each sub too (0x01), which would only pass the call on.
BEGIN { $^P &= ~0x01; }
our $COV_BITS = 1 << 16;
our $MASK = $COV_BITS - 1;
my $map = "\0" x $COV_BITS;
my $prev = 0;
# The map's file, opened once: the engine reads the one file for as long as
# this process runs. The processes of a run share it, so each writes only the
# edges it hit, and each of them once.
my $map_fh;
# The edges that are not in the file yet, and one that this process put there.
my @new;
my $written;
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
# The file of the statement before, and its lines if it is traced.
my $current = '';
my $lines;
# A statement is about to run. This is most of what an input costs, so all of it
# is done in place.
sub DB::DB {
    my (undef, $file, $line) = caller;
    if ($file ne $current) {
        $current = $file;
        $lines = $files{$file};
        if (!defined $lines && (!length($prefix) || index($file, $prefix) == 0)) {
            $lines = $files{$file} = {};
        }
    }
    return if !defined $lines;
    my $block = $lines->{$line};
    if (!defined $block) {
        $block = $lines->{$line} = _fnv($file, $line);
        $covered{"$file:$line"} = 1;
    }
    my $idx = $prev ^ $block;
    $prev = $block >> 1;
    return if vec($map, $idx, 8);
    vec($map, $idx, 8) = 1;
    push @new, $idx;
}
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
# Before an input: when the engine has cleared the file, to see what this input
# hits, no edge is in it any more.
sub begin_input {
    $prev = 0;
    return if !defined $written;
    sysseek($map_fh, $written, 0);
    my $byte = '';
    sysread($map_fh, $byte, 1);
    return if $byte ne "\0";
    $map = "\0" x $COV_BITS;
    @new = ();
}
sub open_map {
    my $path = $ENV{BHF_COV_SHM} or return;
    my $fh;
    open($fh, '+<', $path) or open($fh, '+>', $path) or return;
    binmode $fh;
    truncate($fh, $COV_BITS) if -s $fh < $COV_BITS;
    $map_fh = $fh;
}
sub flush {
    return if !@new;
    open_map() if !defined $map_fh;
    return if !defined $map_fh;
    for my $idx (@new) {
        sysseek($map_fh, $idx, 0);
        syswrite($map_fh, substr($map, $idx, 1));
    }
    $written = $new[-1];
    @new = ();
}
1;
