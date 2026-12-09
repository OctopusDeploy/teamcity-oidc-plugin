package com.octopus.teamcity.oidc.it;

import com.microsoft.playwright.Browser;
import com.microsoft.playwright.BrowserContext;
import com.microsoft.playwright.BrowserType;
import com.microsoft.playwright.Locator;
import com.microsoft.playwright.Page;
import com.microsoft.playwright.Playwright;
import com.microsoft.playwright.assertions.PlaywrightAssertions;
import com.microsoft.playwright.options.LoadState;
import com.microsoft.playwright.options.SelectOption;
import com.microsoft.playwright.options.WaitForSelectorState;
import org.junit.jupiter.api.AfterAll;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.BeforeEach;
import org.junit.jupiter.api.Test;

import java.util.function.Consumer;

import static org.assertj.core.api.Assertions.assertThat;

/**
 * Browser-driven UI integration tests for the JWT build feature editor.
 * <p>
 * Uses the shared {@link SharedStack} TeamCity server, sets the global server root URL it needs
 * (a fake {@code https://} form of the mapped URL, so the plugin's HTTPS-required validation
 * passes — Playwright still drives the UI over plain HTTP), creates a project and build type via
 * the REST API, then uses Playwright/Chromium to drive the build feature editor.
 * <p>
 * Run with: {@code mvn verify -pl integration-tests -Dit.test=BuildFeatureUIIT}
 * Build the plugin zip first: {@code mvn package -DskipTests}
 */
public class BuildFeatureUIIT {

    private static final String PROJECT_ID = "UITest";
    private static final String BUILD_TYPE_ID = "UITest_Build";
    private static final String TEMPLATE_ID = "UITest_Template";

    static String baseUrl;
    static TeamCityClient tc;
    static String superUserAuthHeader;

    /** ID of the JWT build feature; refreshed in @BeforeEach to ensure clean state. */
    static String featureId;

    static Playwright playwright;
    static Browser browser;

    @BeforeAll
    static void setUpSuite() throws Exception {
        SharedStack.ensureStarted();
        tc = SharedStack.teamCity();
        baseUrl = SharedStack.tcBaseUrl();
        superUserAuthHeader = tc.authHeader();

        // Set the global root URL to a fake https:// form of the mapped URL so the plugin's
        // HTTPS-required validation passes (it only checks the scheme; Playwright still drives the
        // UI over plain HTTP). createAdminUser satisfies TC's first-run "Create Administrator" gate.
        tc.setRootUrl(baseUrl.replaceFirst("^http://", "https://"));
        tc.createAdminUser("admin", "admin");
        createProjectAndBuildType();
        featureId = addBuildFeature();
        // A template with the OIDC feature, for the template-specific tests. The template
        // and its feature are read-only in those tests, so they are created once here.
        tc.createBuildTypeTemplate(TEMPLATE_ID, "UI Test Template", PROJECT_ID);
        addBuildFeatureToTemplate();

        playwright = Playwright.create();
        browser = playwright.chromium().launch(new BrowserType.LaunchOptions().setHeadless(true));
    }

    @AfterAll
    static void tearDownSuite() {
        if (browser != null) browser.close();
        if (playwright != null) playwright.close();
    }

    /**
     * Delete and re-create the build feature before each test so every test starts
     * from a known clean state (default algorithm, TTL, empty claims, empty audience).
     */
    @BeforeEach
    void resetFeature() throws Exception {
        tc.delete("/httpAuth/app/rest/buildTypes/" + BUILD_TYPE_ID + "/features/" + featureId);
        featureId = addBuildFeature();
    }

    // -------------------------------------------------------------------------
    // Tests
    // -------------------------------------------------------------------------

    @Test
    void allDimensionsUncheckedByDefaultInUi() {
        inFeatureEditor(page -> {
            final var checkboxes = page.locator(".jwt-subject-dimension-cb").all();
            assertThat(checkboxes).as("at least one optional-dimension checkbox should be rendered").isNotEmpty();
            for (final var cb : checkboxes) {
                // Assert via a value-specific locator so the auto-retrying assertion's failure
                // message names the dimension — LocatorAssertions has no AssertJ-style .as().
                // (Web-first assertion: the checkbox may not have painted at first check.)
                final var value = cb.getAttribute("value");
                PlaywrightAssertions.assertThat(page.locator(".jwt-subject-dimension-cb[value='" + value + "']"))
                        .not().isChecked();
            }
        });
    }

    @Test
    void checkingDimensionPersistsAfterSave() throws Exception {
        editFeature(page ->
                page.locator(".jwt-subject-dimension-cb[value='trigger_type']").check());

        assertThat((String) tc.featureProperties(BUILD_TYPE_ID, featureId).get("subject_dimensions"))
                .as("saved subject_dimensions should list trigger_type")
                .isEqualTo("trigger_type");
    }

    @Test
    void uncheckingAllDimensionsSavesEmptyPropertyValue() throws Exception {
        // Phase 1: check all dimensions so subject_dimensions becomes non-empty
        editFeature(page -> forEachDimensionCheckbox(page, Locator::check));
        // Phase 2: uncheck every checkbox, verify empty subject_dimensions is stored
        editFeature(page -> forEachDimensionCheckbox(page, Locator::uncheck));

        assertThat((String) tc.featureProperties(BUILD_TYPE_ID, featureId).get("subject_dimensions"))
                .as("all dimensions unchecked should store empty string (the default-minimal sub)")
                .isNullOrEmpty();
    }

    @Test
    void algorithmSelectionPersistsAfterSave() throws Exception {
        editFeature(page -> page.selectOption("#algorithm", "ES256"));

        assertThat(tc.featureProperties(BUILD_TYPE_ID, featureId).get("algorithm"))
                .as("algorithm should be ES256 after selecting and saving")
                .isEqualTo("ES256");
    }

    @Test
    void ttlMinutesPersistsAfterSave() throws Exception {
        editFeature(page -> page.locator("#ttl_minutes").fill("15"));

        assertThat(tc.featureProperties(BUILD_TYPE_ID, featureId).get("ttl_minutes"))
                .as("ttl_minutes should be 15 after saving")
                .isEqualTo("15");
    }

    @Test
    void audiencePersistsAfterSave() throws Exception {
        editFeature(page -> page.locator("#audience").fill("api://MyTestAudience"));

        assertThat(tc.featureProperties(BUILD_TYPE_ID, featureId).get("audience"))
                .as("audience should match saved value")
                .isEqualTo("api://MyTestAudience");
    }

    @Test
    void liveSubjectPreviewIsMinimalByDefault() {
        inFeatureEditor(page ->
                // With no optional dimensions configured (the default), the preview should be just
                // project + build_type using the build type's actual internal IDs.
                assertThat(page.locator("#jwtSubjectPreview").inputValue())
                        .matches("project:[a-zA-Z0-9_]+:build_type:[a-zA-Z0-9_]+"));
    }

    @Test
    void liveSubjectPreviewReflectsCheckboxToggle() {
        inFeatureEditor(page -> {
            final var beforeToggle = page.locator("#jwtSubjectPreview").inputValue();
            assertThat(beforeToggle).doesNotContain(":trigger_type:");

            page.locator(".jwt-subject-dimension-cb[value='trigger_type']").check();
            assertThat(page.locator("#jwtSubjectPreview").inputValue())
                    .as("preview should append :trigger_type:<placeholder> when the checkbox is enabled")
                    .startsWith(beforeToggle)
                    .contains(":trigger_type:");

            page.locator(".jwt-subject-dimension-cb[value='trigger_type']").uncheck();
            assertThat(page.locator("#jwtSubjectPreview").inputValue())
                    .as("preview should revert to the minimal form when the checkbox is disabled")
                    .isEqualTo(beforeToggle);
        });
    }

    @Test
    void savedSubjectDimensionsArePreCheckedOnReopen() throws Exception {
        // Configure the feature with subject_dimensions=trigger_type via REST so the UI has
        // a non-default state to load. Opening the dialog should reflect that — trigger_type
        // checkbox checked, preview includes the segment — without further user interaction.
        tc.setFeatureProperty(BUILD_TYPE_ID, featureId, "subject_dimensions", "trigger_type");

        inFeatureEditor(page -> {
            PlaywrightAssertions.assertThat(page.locator(".jwt-subject-dimension-cb[value='trigger_type']"))
                    .isChecked();
            assertThat(page.locator("#jwtSubjectPreview").inputValue())
                    .as("preview should include the trigger_type segment from the saved state")
                    .contains(":trigger_type:");
        });
    }

    @Test
    void invalidTtlShowsValidationErrorAndDoesNotSave() throws Exception {
        inFeatureEditor(page -> {
            // 999999 is well above the 1440 hard cap; TC's properties processor rejects it.
            page.locator("#ttl_minutes").fill("999999");
            page.locator("#submitBuildFeatureId").click();
            // Wait for the server-side validation response — the error span starts empty
            // and TC populates it via the failed-save AJAX response.
            page.locator("#error_ttl_minutes").filter(new Locator.FilterOptions()
                    .setHasText("Token lifetime")).waitFor();
            assertThat(page.locator("#submitBuildFeatureId").isVisible())
                    .as("modal should still be open after validation failure")
                    .isTrue();
        });

        // Confirm via REST that the persisted value is unchanged.
        assertThat(tc.featureProperties(BUILD_TYPE_ID, featureId).get("ttl_minutes"))
                .as("invalid TTL should not have persisted")
                .isEqualTo("10");
    }

    @Test
    void connectionSelectionLocksInlineFieldsToConnectionValues() throws Exception {
        // Create a connection at _Root so it is visible to the UITest project.
        final var connectionId = tc.createOidcConnection("_Root", "UI Test Conn",
                "api://ui-test-audience", 30, "ES256", "");

        inFeatureEditor(page -> {
            // The readonly Issuer (iss) row is always visible at the top with a real URL.
            PlaywrightAssertions.assertThat(page.locator("#jwtIssuerUrl")).isVisible();
            assertThat(page.locator("#jwtIssuerUrl").inputValue()).startsWith("https://");
            assertThat(page.locator("#jwtIssuerUrl").getAttribute("readonly")).isNotNull();

            // Connection dropdown must exist and list the new connection.
            PlaywrightAssertions.assertThat(page.locator("#connection_id")).isVisible();
            assertThat(page.locator("#connection_id option").allInnerTexts()
                    .stream().map(String::trim).toList()).contains("UI Test Conn");

            // Initial state: no connection selected — inline fields editable, no jwt-locked class.
            PlaywrightAssertions.assertThat(page.locator("#audience")).isVisible();
            PlaywrightAssertions.assertThat(page.locator("#audience")).isEditable();
            assertThat(page.locator("#audience").evaluate("el => el.classList.contains('jwt-locked')"))
                    .isEqualTo(false);

            page.selectOption("#connection_id",
                    new SelectOption().setValue(connectionId));

            // Inline fields remain visible but switch to readonly mode populated with the
            // connection's values and styled with the jwt-locked gray treatment.
            PlaywrightAssertions.assertThat(page.locator("#audience")).isVisible();
            assertThat(page.locator("#audience").inputValue()).isEqualTo("api://ui-test-audience");
            assertThat(page.locator("#audience").getAttribute("readonly")).isNotNull();
            assertThat(page.locator("#audience").evaluate("el => el.classList.contains('jwt-locked')"))
                    .isEqualTo(true);
            // TTL stays editable, not locked, with the connection's TTL as the placeholder.
            PlaywrightAssertions.assertThat(page.locator("#ttl_minutes")).isEditable();
            assertThat(page.locator("#ttl_minutes").getAttribute("readonly")).isNull();
            assertThat(page.locator("#ttl_minutes").getAttribute("placeholder")).isEqualTo("30");
            assertThat(page.locator("#algorithm").inputValue()).isEqualTo("ES256");
            PlaywrightAssertions.assertThat(page.locator("#algorithm")).isDisabled();

            // Switch back to "(none)".
            page.selectOption("#connection_id",
                    new SelectOption().setValue(""));

            // Inline fields are editable again and the jwt-locked class is removed.
            PlaywrightAssertions.assertThat(page.locator("#audience")).isEditable();
            assertThat(page.locator("#audience").getAttribute("readonly")).isNull();
            assertThat(page.locator("#audience").evaluate("el => el.classList.contains('jwt-locked')"))
                    .isEqualTo(false);
            PlaywrightAssertions.assertThat(page.locator("#algorithm")).isEnabled();
        });
    }

    @Test
    void connectionSelectionPersistsAfterSave() throws Exception {
        final var connectionId = tc.createOidcConnection("_Root", "UI Test Conn Persist",
                "api://ui-test-persist", 20, "RS256", "");

        editFeature(page -> page.selectOption("#connection_id",
                new SelectOption().setValue(connectionId)));

        assertThat(tc.featureProperties(BUILD_TYPE_ID, featureId).get("connection_id"))
                .as("connection_id should persist to the saved build feature properties")
                .isEqualTo(connectionId);

        final var savedProps = tc.featureProperties(BUILD_TYPE_ID, featureId);
        assertThat(savedProps).doesNotContainKeys("audience", "algorithm");
        assertThat((String) savedProps.get("subject_dimensions")).isNullOrEmpty();
        assertThat(savedProps.get("ttl_minutes"))
                .as("a TTL differing from the connection persists as an override")
                .isEqualTo("10");

        // Reopen the editor and verify the dropdown still reflects the saved selection,
        // and that the inline fields are in connection-locked mode populated from the
        // connection's values.
        inFeatureEditor(page -> {
            assertThat(page.locator("#connection_id").inputValue()).isEqualTo(connectionId);
            assertThat(page.locator("#audience").inputValue()).isEqualTo("api://ui-test-persist");
            assertThat(page.locator("#audience").getAttribute("readonly")).isNotNull();
            assertThat(page.locator("#ttl_minutes").inputValue()).isEqualTo("10");
            assertThat(page.locator("#ttl_minutes").getAttribute("placeholder")).isEqualTo("20");
            assertThat(page.locator("#ttl_minutes").getAttribute("readonly")).isNull();
            assertThat(page.locator("#algorithm").inputValue()).isEqualTo("RS256");
            PlaywrightAssertions.assertThat(page.locator("#algorithm")).isDisabled();
        });
    }

    @Test
    void connectionWithSubjectScopingChecksAndDisablesCheckboxes() throws Exception {
        // Use trigger_type — the branch checkbox is only rendered when the build type
        // has a VCS root attached, while trigger_type is always present.
        final var connectionId = tc.createOidcConnection("_Root", "UI Test Conn Subjects",
                "api://ui-test-subj", 20, "RS256", "trigger_type");

        inFeatureEditor(page -> {
            final var triggerType = page.locator(".jwt-subject-dimension-cb[value='trigger_type']");

            // Pre-selection: unchecked and editable.
            PlaywrightAssertions.assertThat(triggerType).not().isChecked();
            PlaywrightAssertions.assertThat(triggerType).isEnabled();

            page.selectOption("#connection_id",
                    new SelectOption().setValue(connectionId));

            // Connection-selected: matching dimensions are checked AND disabled.
            PlaywrightAssertions.assertThat(triggerType).isChecked();
            PlaywrightAssertions.assertThat(triggerType).isDisabled();
            // Live preview reflects the connection's dimensions.
            assertThat(page.locator("#jwtSubjectPreview").inputValue()).contains(":trigger_type:");

            // Switch back: checkbox returns to unchecked + enabled.
            page.selectOption("#connection_id",
                    new SelectOption().setValue(""));
            PlaywrightAssertions.assertThat(triggerType).not().isChecked();
            PlaywrightAssertions.assertThat(triggerType).isEnabled();
        });
    }

    @Test
    void unknownSubjectDimensionShowsValidationErrorAndDoesNotSave() throws Exception {
        inFeatureEditor(page -> {
            // The UI checkboxes never produce invalid values, but a direct edit (REST /
            // Kotlin DSL) could. Simulate that by writing a garbage value into the hidden
            // form field via JS and clicking Save. Dispatch input + change so any TC dirty-
            // state detection notices the field changed.
            page.evaluate("(() => {"
                    + " const el = document.getElementById('subject_dimensions');"
                    + " el.value = 'brnach';"
                    + " el.dispatchEvent(new Event('input', {bubbles: true}));"
                    + " el.dispatchEvent(new Event('change', {bubbles: true}));"
                    + "})()");
            page.locator("#submitBuildFeatureId").click();
            page.locator("#error_subject_dimensions").filter(new Locator.FilterOptions()
                    .setHasText("brnach")).waitFor();
            assertThat(page.locator("#submitBuildFeatureId").isVisible())
                    .as("modal should still be open after validation failure")
                    .isTrue();
        });

        // Confirm via REST that the persisted value is unchanged (still empty / default).
        assertThat((String) tc.featureProperties(BUILD_TYPE_ID, featureId).get("subject_dimensions"))
                .as("invalid dimension value should not have persisted")
                .isNullOrEmpty();
    }

    @Test
    void templateResolvesConnectionsAndIssuesRepresentativeTestToken() throws Exception {
        // A connection at _Root is visible to the template's project, so the template
        // editor should list it.
        tc.createOidcConnection("_Root", "Template Test Conn",
                "api://template-test", 15, "RS256", "");

        try (final var context = newLoggedInContext()) {
            final var page = context.newPage();
            navigateToTemplateFeatureEditor(page);

            // The connection dropdown renders and lists the connection.
            PlaywrightAssertions.assertThat(page.locator("#connection_id")).isVisible();
            assertThat(page.locator("#connection_id option").allInnerTexts()
                    .stream().map(String::trim).toList())
                    .as("template editor should list connections from the template's project")
                    .contains("Template Test Conn");

            // The Connections link carries the template's project external id.
            assertThat(page.locator("#row_connection_id a").first().getAttribute("href"))
                    .as("Connections link should point at the template's project")
                    .contains("projectId=" + PROJECT_ID);

            // Test Connection issues a representative token for the template (sub uses a
            // <build_type_id> placeholder). Issuance is a local signing operation; the
            // discovery/JWKS steps that follow make outbound HTTPS calls the fake root URL
            // can't satisfy in this harness, so this only asserts on the issuance row.
            page.locator("input[value='Test Connection']").click();
            page.locator("#jwtRow0").filter(new Locator.FilterOptions()
                    .setHasText("Representative JWT issued for template")).waitFor();
        }
    }

    @Test
    void connectionSaveStripsInheritedFieldsAndEqualTtl() throws Exception {
        final var connectionId = tc.createOidcConnection("_Root", "UI Test Conn Strip",
                "api://ui-test-strip", 10, "RS256", "");

        // Feature starts (from addBuildFeature) with ttl_minutes=10, matching the connection.
        editFeature(page -> page.selectOption("#connection_id", new SelectOption().setValue(connectionId)));

        final var props = tc.featureProperties(BUILD_TYPE_ID, featureId);
        assertThat(props.get("connection_id")).isEqualTo(connectionId);
        assertThat(props).doesNotContainKeys("audience", "algorithm");
        assertThat((String) props.get("subject_dimensions")).isNullOrEmpty();
        assertThat(props.get("ttl_minutes"))
                .as("ttl equal to the connection is stripped so it inherits")
                .isNull();
    }

    @Test
    void clearedTtlOnConnectionFeatureInheritsWithPlaceholderOnReopen() throws Exception {
        final var connectionId = tc.createOidcConnection("_Root", "UI Test Conn TTL Inherit",
                "api://ttl-inherit", 60, "RS256", "");
        // addBuildFeature seeds ttl_minutes=10; pointing the feature at the connection makes 10 an override.
        tc.setFeatureProperty(BUILD_TYPE_ID, featureId, "connection_id", connectionId);

        // Clear the TTL field and save — the override should be dropped from config.
        editFeature(page -> page.locator("#ttl_minutes").fill(""));
        assertThat((String) tc.featureProperties(BUILD_TYPE_ID, featureId).get("ttl_minutes"))
                .as("cleared TTL must not persist as an override")
                .isNullOrEmpty();

        // Reopen: the field is empty and shows the connection's TTL as its placeholder (inherit), not "10".
        inFeatureEditor(page -> {
            assertThat(page.locator("#ttl_minutes").inputValue()).isEmpty();
            assertThat(page.locator("#ttl_minutes").getAttribute("placeholder")).isEqualTo("60");
        });
    }

    @Test
    void connectionEditorShowsIssuanceFieldsAndSyncsTheSubjectPreview() {
        inNewConnectionDialog(page -> {
            assertIssuanceFieldsVisible(page);
            assertLifetimeHelpShowsDefaultAndServerMaximum(page);
            assertSubjectPreview(page, "project:<project_id>:build_type:<build_type_id>");

            checkConnectionSubjectDimension(page, "connection");

            assertSubjectPreview(page, "connection_project:<connection_project_id>:connection:<connection_id>:"
                    + "project:<project_id>:build_type:<build_type_id>");
            assertSavedSubjectDimensions(page, "connection");
        });
    }

    @Test
    void artifactoryFeatureEditorListsArtifactoryConnections() throws Exception {
        final var buildTypeId = "UITest_Artifactory";
        tc.createBuildType(buildTypeId, "UI Test Artifactory Build", PROJECT_ID);
        final var connectionId = tc.createArtifactoryConnection(
                PROJECT_ID, "UI Test Artifactory", "https://artifactory.example.com", "teamcityprod");
        tc.post("/httpAuth/app/rest/buildTypes/" + buildTypeId + "/features", """
                {"type":"artifactory-access-token","properties":{"property":[
                    {"name":"connection_id","value":"%s"}
                ]}}
                """.formatted(connectionId));

        try (final var context = newLoggedInContext()) {
            final var page = context.newPage();
            page.navigate(baseUrl + "/admin/editBuildFeatures.html?id=buildType:" + buildTypeId);
            page.waitForLoadState();
            page.locator("text=Artifactory Access Token").first().waitFor();
            page.locator("td.edit a").first().click();
            final var connectionSelect = page.locator("#connection_id");
            connectionSelect.waitFor(new Locator.WaitForOptions().setState(WaitForSelectorState.ATTACHED));

            PlaywrightAssertions.assertThat(connectionSelect.locator("option[value='" + connectionId + "']"))
                    .hasText(java.util.regex.Pattern.compile("UI Test Artifactory"));
            PlaywrightAssertions.assertThat(connectionSelect).hasValue(connectionId);
            saveBuildFeature(page);

            PlaywrightAssertions.assertThat(page.locator("body"))
                    .containsText("vars: %artifactory.token%, %artifactory.username%");
        }
    }

    // -------------------------------------------------------------------------
    // Playwright helpers
    // -------------------------------------------------------------------------

    /** Opens the project's Connections tab, shows the Add dialog for an OIDC connection, and runs {@code action}. */
    private void inNewConnectionDialog(final Consumer<Page> action) {
        try (final var context = newLoggedInContext()) {
            final var page = context.newPage();
            page.navigate(baseUrl + "/admin/editProject.html?projectId=" + PROJECT_ID + "&tab=oauthConnections");
            page.waitForLoadState();
            page.evaluate("BS.OAuthConnectionDialog.showAddDialog('oidc-identity-token')");
            page.locator("#ttl_minutes").waitFor();
            action.accept(page);
        }
    }

    private void assertIssuanceFieldsVisible(final Page page) {
        PlaywrightAssertions.assertThat(page.locator("#ttl_minutes")).isVisible();
        PlaywrightAssertions.assertThat(page.locator("#audience")).isVisible();
        PlaywrightAssertions.assertThat(page.locator("#algorithm")).isVisible();
    }

    private void assertLifetimeHelpShowsDefaultAndServerMaximum(final Page page) {
        assertThat(page.locator("#ttl_minutes").locator("xpath=ancestor::td[1]").innerText())
                .containsPattern("Default: 10 minutes; max: \\d+ minutes");
    }

    private void checkConnectionSubjectDimension(final Page page, final String dimension) {
        page.locator(".oidc-conn-dimension-cb[value='" + dimension + "']").check();
    }

    private void assertSubjectPreview(final Page page, final String expected) {
        PlaywrightAssertions.assertThat(page.locator("#oidcConnSubjectPreview")).hasValue(expected);
    }

    private void assertSavedSubjectDimensions(final Page page, final String expected) {
        PlaywrightAssertions.assertThat(page.locator("#subject_dimensions")).hasValue(expected);
    }

    /**
     * Opens a fresh logged-in browser context, navigates to the feature editor, and runs
     * {@code action}. Does not click Save — use for read-only inspection or for tests that
     * explicitly handle their own save / validation-error flow.
     */
    private void inFeatureEditor(final Consumer<Page> action) {
        try (final var context = newLoggedInContext()) {
            final var page = context.newPage();
            navigateToFeatureEditor(page);
            action.accept(page);
        }
    }

    /**
     * Opens a fresh feature editor, runs {@code action}, then clicks Save and waits for the
     * modal to close. Built on top of {@link #inFeatureEditor} — use for the common
     * "edit one field and save" pattern.
     */
    private void editFeature(final Consumer<Page> action) {
        inFeatureEditor(page -> {
            action.accept(page);
            saveBuildFeature(page);
        });
    }

    /** Applies {@code action} to every {@code .jwt-subject-dimension-cb} on the page. */
    private void forEachDimensionCheckbox(final Page page, final Consumer<Locator> action) {
        for (final var cb : page.locator(".jwt-subject-dimension-cb").all()) {
            action.accept(cb);
        }
    }

    /**
     * Creates a browser context that authenticates every request via HTTP Basic auth using
     * the TC super-user token. Bypasses the login form (which would otherwise need to drive
     * the RSA-encrypted password flow) — TC accepts super-user Basic auth on admin URLs
     * directly. The first-run "Create Administrator Account" wizard is separately satisfied
     * by createAdminUserToBypassFirstRunWizard.
     */
    private BrowserContext newLoggedInContext() {
        return browser.newContext(new Browser.NewContextOptions()
                .setExtraHTTPHeaders(java.util.Map.of("Authorization", superUserAuthHeader)));
    }

    private void navigateToFeatureEditor(final Page page) {
        openFeatureEditor(page, "buildType:" + BUILD_TYPE_ID);
    }

    private void navigateToTemplateFeatureEditor(final Page page) {
        openFeatureEditor(page, "template:" + TEMPLATE_ID);
    }

    private void openFeatureEditor(final Page page, final String editId) {
        // The TC build feature editor is a modal: navigate to the features list, then click
        // Edit, which triggers BS.BuildFeatureDialog.showEditDialog (a JS function that
        // AJAX-loads /admin/showFeatureParams.html into a modal). Waiting on the feature
        // title before clicking ensures the row is rendered; waiting on a known field
        // inside the dialog confirms the modal has rendered before tests interact with it.
        page.navigate(baseUrl + "/admin/editBuildFeatures.html?id=" + editId);
        page.waitForLoadState();
        try {
            page.locator("text=OIDC Identity Token").first().waitFor();
            page.locator("td.edit a").first().click();
            // #subject_dimensions is a hidden input — wait for it to be attached to the DOM
            // (Playwright's default waitFor requires visible, which a hidden input never becomes).
            page.locator("#subject_dimensions").waitFor(new Locator.WaitForOptions()
                    .setState(WaitForSelectorState.ATTACHED));
        } catch (final RuntimeException e) {
            try {
                page.screenshot(new Page.ScreenshotOptions()
                        .setPath(java.nio.file.Paths.get("/tmp/uiit-failed-" + System.currentTimeMillis() + ".png"))
                        .setFullPage(true));
                java.nio.file.Files.writeString(
                        java.nio.file.Paths.get("/tmp/uiit-failed-" + System.currentTimeMillis() + ".html"),
                        page.content());
                System.err.println("UIIT navigation failed; page URL=" + page.url());
            } catch (final Exception ignored) {}
            throw e;
        }
    }

    private void saveBuildFeature(final Page page) {
        // The Save button lives in the modal's chrome (not the JSP fragment). After
        // clicking, wait for it to become hidden — TC reuses the modal DOM so we can't
        // wait for DETACHED, but visibility flips when the modal opens/closes.
        page.locator("#submitBuildFeatureId").click();
        page.locator("#submitBuildFeatureId").waitFor(new Locator.WaitForOptions()
                .setState(WaitForSelectorState.HIDDEN));
        page.waitForLoadState(LoadState.NETWORKIDLE);
    }

    // -------------------------------------------------------------------------
    // REST API helpers
    // -------------------------------------------------------------------------

    private static String addBuildFeature() throws Exception {
        final var featureJson = """
                {"type":"oidc-plugin","properties":{"property":[
                    {"name":"ttl_minutes","value":"10"},
                    {"name":"algorithm","value":"RS256"},
                    {"name":"subject_dimensions","value":""},
                    {"name":"audience","value":""}
                ]}}
                """;
        final var body = tc.post("/httpAuth/app/rest/buildTypes/" + BUILD_TYPE_ID + "/features", featureJson);
        return (String) Json.parse(body).get("id");
    }

    private static void addBuildFeatureToTemplate() throws Exception {
        final var featureJson = """
                {"type":"oidc-plugin","properties":{"property":[
                    {"name":"ttl_minutes","value":"10"},
                    {"name":"algorithm","value":"RS256"},
                    {"name":"subject_dimensions","value":""},
                    {"name":"audience","value":""}
                ]}}
                """;
        tc.post("/httpAuth/app/rest/buildTypes/id:" + TEMPLATE_ID + "/features", featureJson);
    }

    private static void createProjectAndBuildType() throws Exception {
        tc.createProject(PROJECT_ID, "UI Test", "_Root");
        tc.createBuildType(BUILD_TYPE_ID, "UI Test Build", PROJECT_ID);
    }
}
