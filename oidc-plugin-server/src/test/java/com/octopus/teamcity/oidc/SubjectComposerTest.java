package com.octopus.teamcity.oidc;

import org.junit.jupiter.api.Test;

import java.util.Optional;
import java.util.Set;

import static org.assertj.core.api.Assertions.assertThat;

class SubjectComposerTest {

    private static final ConnectionIdentity CONNECTION = new ConnectionIdentity("conn1", "project3");

    @Test
    void projectAndBuildTypeAreAlwaysPresent() {
        assertThat(SubjectComposer.compose(Set.of(), Optional.empty(), "project7", "bt42", "", "vcsTrigger"))
                .isEqualTo("project:project7:build_type:bt42");
    }

    @Test
    void connectionPrefixComesFirstWhenDimensionIsSet() {
        assertThat(SubjectComposer.compose(Set.of("connection"), Optional.of(CONNECTION), "project7", "bt42", "", "user"))
                .isEqualTo("connection_project:project3:connection:conn1:project:project7:build_type:bt42");
    }

    @Test
    void connectionPrefixIsOmittedWithoutAConnection() {
        assertThat(SubjectComposer.compose(Set.of("connection"), Optional.empty(), "project7", "bt42", "", "user"))
                .isEqualTo("project:project7:build_type:bt42");
    }

    @Test
    void buildTypeSegmentIsOmittedWhenThereIsNoBuildType() {
        assertThat(SubjectComposer.compose(Set.of("connection"), Optional.of(CONNECTION), "project7", null, "", "user"))
                .isEqualTo("connection_project:project3:connection:conn1:project:project7");
    }

    @Test
    void branchThenTriggerTypeAreAppendedWhenConfigured() {
        assertThat(SubjectComposer.compose(Set.of("branch", "trigger_type"), Optional.empty(), "project7", "bt42", "main", "user"))
                .isEqualTo("project:project7:build_type:bt42:branch:main:trigger_type:user");
    }

    @Test
    void emptyBranchIsOmitted() {
        assertThat(SubjectComposer.compose(Set.of("branch"), Optional.empty(), "project7", "bt42", "", "user"))
                .isEqualTo("project:project7:build_type:bt42");
    }

    @Test
    void connectionPrefixUsesTheIdentitysProjectAndId() {
        assertThat(SubjectComposer.compose(Set.of("connection"),
                Optional.of(new ConnectionIdentity("octopus-oidc", "project3")), "project7", "bt42", "", "user"))
                .isEqualTo("connection_project:project3:connection:octopus-oidc:project:project7:build_type:bt42");
    }

    @Test
    void templateWithoutDimensionsIsProjectAndBuildType() {
        assertThat(SubjectComposer.template(null)).isEqualTo("project:<project_id>:build_type:<build_type_id>");
        assertThat(SubjectComposer.template("  ")).isEqualTo("project:<project_id>:build_type:<build_type_id>");
    }

    @Test
    void templateAppendsEveryDimensionInTheFixedOrder() {
        assertThat(SubjectComposer.template("trigger_type, branch ,connection"))
                .isEqualTo("connection_project:<connection_project_id>:connection:<connection_id>:"
                        + "project:<project_id>:build_type:<build_type_id>:branch:<branch>:trigger_type:<trigger_type>");
    }

    @Test
    void templateUsesTheGivenConnectionIds() {
        assertThat(SubjectComposer.template("connection", "project3", "conn1"))
                .isEqualTo("connection_project:project3:connection:conn1:project:<project_id>:build_type:<build_type_id>");
    }

    @Test
    void templateToleratesRepeatedAndUnknownDimensions() {
        assertThat(SubjectComposer.template("branch,branch,bogus"))
                .isEqualTo("project:<project_id>:build_type:<build_type_id>:branch:<branch>");
    }
}
