package com.example.pac.policy;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatThrownBy;

import com.example.pac.exception.Exceptions.BadRequestException;
import org.junit.jupiter.api.Test;

class LineDiffTest {

    @Test
    void identicalTextHasNoChanges() {
        LineDiff.Result r = LineDiff.diff("a\nb\nc", "a\nb\nc");
        assertThat(r.additions()).isZero();
        assertThat(r.deletions()).isZero();
        assertThat(r.lines()).containsExactly("  a", "  b", "  c");
    }

    @Test
    void reportsAddedRemovedAndChangedLines() {
        LineDiff.Result r = LineDiff.diff("package authz\nallow if x\nallow if y", "package authz\nallow if x\nallow if z\nallow if w");
        assertThat(r.lines()).containsExactly("  package authz", "  allow if x", "- allow if y", "+ allow if z", "+ allow if w");
        assertThat(r.additions()).isEqualTo(2);
        assertThat(r.deletions()).isEqualTo(1);
    }

    @Test
    void emptySideIsAllAdditionsOrAllDeletions() {
        assertThat(LineDiff.diff("", "a\nb").additions()).isEqualTo(2);
        assertThat(LineDiff.diff("a\nb", "").deletions()).isEqualTo(2);
        assertThat(LineDiff.diff(null, null).lines()).isEmpty();
    }

    @Test
    void refusesAbsurdlyLongInputs() {
        String big = "x\n".repeat(LineDiff.MAX_LINES + 10);
        assertThatThrownBy(() -> LineDiff.diff(big, "y")).isInstanceOf(BadRequestException.class);
    }
}
