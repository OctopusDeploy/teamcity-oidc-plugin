<%@ page contentType="text/html;charset=UTF-8" pageEncoding="UTF-8" %>
<%@ include file="/include-internal.jsp"%>
<%@ taglib prefix="props" tagdir="/WEB-INF/tags/props" %>
<%@ taglib prefix="l" tagdir="/WEB-INF/tags/layout" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<%@ page import="com.octopus.teamcity.oidc.ArtifactoryConnection" %>
<link rel="stylesheet" href="${pageContext.request.contextPath}/plugins/teamcity-oidc-plugin/jwt-admin.css"/>

<tr>
    <th><nobr><label for="displayName">Display name: <l:star/></label></nobr></th>
    <td>
        <props:textProperty name="displayName" value="${propertiesBean.properties['displayName']}" style="width:30em;"/>
        <span class="smallNote jwt-field-note">Label shown in the build feature dropdown and the connections list.</span>
        <span class="error" id="error_displayName"></span>
    </td>
</tr>
<tr>
    <th><nobr><label for="artifactory_url">Artifactory URL: <l:star/></label></nobr></th>
    <td>
        <props:textProperty name="artifactory_url" style="width:30em;"/>
        <span class="smallNote jwt-field-note">Base URL of the JFrog Platform. The TeamCity server posts the JWT to <code>&lt;URL&gt;/access/api/v1/oidc/token</code> at build start.</span>
        <span class="error" id="error_artifactory_url"></span>
    </td>
</tr>
<tr>
    <th><nobr><label for="artifactory_provider_name">Provider name: <l:star/></label></nobr></th>
    <td>
        <props:textProperty name="artifactory_provider_name" style="width:30em;"/>
        <span class="smallNote jwt-field-note">Name of the OIDC integration in Artifactory that trusts this TeamCity server.</span>
        <span class="error" id="error_artifactory_provider_name"></span>
    </td>
</tr>
<tr>
    <th><nobr><label for="token_variable_name">Token parameter:</label></nobr></th>
    <td>
        <props:textProperty name="token_variable_name" style="width:30em;"/>
        <span class="smallNote jwt-field-note">Receives the access token, masked in build logs. Blank = <code>artifactory.token</code>.</span>
        <span class="error" id="error_token_variable_name"></span>
    </td>
</tr>
<tr>
    <th><nobr><label for="username_variable_name">Username parameter:</label></nobr></th>
    <td>
        <props:textProperty name="username_variable_name" style="width:30em;"/>
        <span class="smallNote jwt-field-note">Receives the Artifactory username. Blank = <code>artifactory.username</code>.</span>
        <span class="error" id="error_username_variable_name"></span>
    </td>
</tr>
<% pageContext.setAttribute("defaultTokenLifetimeMinutes", ArtifactoryConnection.DEFAULT_TTL_MINUTES); %>
<c:set var="audienceBlankNote" value="Leave blank to use the Artifactory URL's host."/>
<%@ include file="issuanceSettingsFields.jspf" %>
<tr>
    <th><nobr>Setup guide:</nobr></th>
    <td>
        <span class="smallNote">
            <a href="https://github.com/OctopusDeploy/teamcity-oidc-plugin/blob/main/docs/artifactory.md" target="_blank" rel="noopener">JFrog Artifactory</a>
        </span>
    </td>
</tr>

<script type="text/javascript">
    // Hide the redundant "Connection type:" row TC's dialog chrome renders
    // before the plugin's fragment, and surface the type name in the OAuth title heading
    // (TC leaves #OAuthConnectionTitle empty for unknown providers).
    $j(document).ready(() => {
        $j('th').filter((_, th) => $j(th).text().trim().startsWith('Connection type'))
                .closest('tr').hide();
        const title = $j('#OAuthConnectionTitle');
        if (title.length) {
            title.text('Artifactory (OIDC)').show();
        }
        $j('#displayName').attr('placeholder', 'e.g. Artifactory production');
        $j('#artifactory_url').attr('placeholder', 'https://packages.example.com');
        $j('#artifactory_provider_name').attr('placeholder', 'e.g. teamcityprod');
        $j('#token_variable_name').attr('placeholder', 'artifactory.token');
        $j('#username_variable_name').attr('placeholder', 'artifactory.username');
    });
</script>
