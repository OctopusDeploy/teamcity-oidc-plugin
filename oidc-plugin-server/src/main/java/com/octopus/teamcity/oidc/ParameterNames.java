package com.octopus.teamcity.oidc;

/**
 * Names of the parameters the plugin stores on build features and connections. They appear in
 * stored and versioned settings and in the editor JSPs; renaming one breaks existing settings.
 */
public final class ParameterNames {

    /** TeamCity's connection display name. */
    public static final String DISPLAY_NAME = "displayName";

    public static final String CONNECTION_ID = "connection_id";
    /** Rendered by a feature editor so validation can skip the feature's own persisted copy; never stored. */
    public static final String SELF_FEATURE_ID = "self_feature_id";

    public static final String AUDIENCE = "audience";
    public static final String TTL_MINUTES = "ttl_minutes";
    public static final String ALGORITHM = "algorithm";
    public static final String SUBJECT_DIMENSIONS = "subject_dimensions";
    public static final String TOKEN_VARIABLE_NAME = "token_variable_name";

    public static final String ARTIFACTORY_URL = "artifactory_url";
    public static final String ARTIFACTORY_PROVIDER_NAME = "artifactory_provider_name";
    public static final String USERNAME_VARIABLE_NAME = "username_variable_name";

    private ParameterNames() {
    }
}
