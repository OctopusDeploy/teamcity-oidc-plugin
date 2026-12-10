package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;

import java.util.List;

/** A collapsible block of lines written to the build log at build start. */
public record BuildLogBlock(@NotNull String name, @NotNull List<String> lines) {

    public BuildLogBlock {
        lines = List.copyOf(lines);
    }
}
