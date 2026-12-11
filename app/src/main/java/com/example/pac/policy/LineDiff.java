package com.example.pac.policy;

import java.util.ArrayList;
import java.util.List;

/**
 * Minimal line diff (longest-common-subsequence) for showing what a policy version changed.
 * Output lines are prefixed "+ ", "- " or "  " (unchanged). Policies are small, so O(n*m) is fine; inputs
 * are capped to keep a hostile 200 KB policy from allocating a huge table.
 */
public final class LineDiff {

    static final int MAX_LINES = 3000;

    public record Result(List<String> lines, int additions, int deletions) {}

    private LineDiff() {}

    public static Result diff(String before, String after) {
        List<String> a = lines(before);
        List<String> b = lines(after);
        if (a.size() > MAX_LINES || b.size() > MAX_LINES) {
            throw new com.example.pac.exception.Exceptions.BadRequestException("policy too long to diff (limit " + MAX_LINES + " lines)");
        }
        int[][] lcs = new int[a.size() + 1][b.size() + 1];
        for (int i = a.size() - 1; i >= 0; i--) {
            for (int j = b.size() - 1; j >= 0; j--) {
                lcs[i][j] = a.get(i).equals(b.get(j)) ? lcs[i + 1][j + 1] + 1 : Math.max(lcs[i + 1][j], lcs[i][j + 1]);
            }
        }
        List<String> out = new ArrayList<>();
        int add = 0;
        int del = 0;
        int i = 0;
        int j = 0;
        while (i < a.size() && j < b.size()) {
            if (a.get(i).equals(b.get(j))) {
                out.add("  " + a.get(i));
                i++;
                j++;
            } else if (lcs[i + 1][j] >= lcs[i][j + 1]) {
                out.add("- " + a.get(i++));
                del++;
            } else {
                out.add("+ " + b.get(j++));
                add++;
            }
        }
        while (i < a.size()) { out.add("- " + a.get(i++)); del++; }
        while (j < b.size()) { out.add("+ " + b.get(j++)); add++; }
        return new Result(out, add, del);
    }

    private static List<String> lines(String s) {
        if (s == null || s.isEmpty()) {
            return List.of();
        }
        return List.of(s.split("\\R", -1));
    }
}
