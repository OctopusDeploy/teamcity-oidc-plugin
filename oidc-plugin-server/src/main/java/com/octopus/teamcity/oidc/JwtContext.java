package com.octopus.teamcity.oidc;

import org.jetbrains.annotations.NotNull;
import org.jetbrains.annotations.Nullable;

/**
 * What a JWT says about who it was issued to, independent of the issuance settings.
 *
 * @param buildTypeExternalId null for a token scoped to a project rather than a build configuration
 * @param buildTypeInternalId null for a token scoped to a project rather than a build configuration
 * @param branch              empty when the build has no branch
 */
public record JwtContext(@NotNull String subject,
                         @NotNull String jwtId,
                         @NotNull String projectExternalId,
                         @NotNull String projectInternalId,
                         @Nullable String buildTypeExternalId,
                         @Nullable String buildTypeInternalId,
                         @NotNull String triggerType,
                         @NotNull String branch) {
}
