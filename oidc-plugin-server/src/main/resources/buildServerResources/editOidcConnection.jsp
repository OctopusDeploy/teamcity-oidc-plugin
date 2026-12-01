<%@ page contentType="text/html;charset=UTF-8" pageEncoding="UTF-8" %>
<%@ include file="/include-internal.jsp"%>
<%@ taglib prefix="props" tagdir="/WEB-INF/tags/props" %>
<%@ taglib prefix="l" tagdir="/WEB-INF/tags/layout" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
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
    <th><nobr><label for="token_variable_name">Variable name:</label></nobr></th>
    <td>
        <props:textProperty name="token_variable_name" style="width:30em;"/>
        <span class="smallNote jwt-field-note">Where the token is written. Blank = <code>jwt.token</code>; features can override.</span>
    </td>
</tr>
<%@ include file="issuanceSettingsFields.jspf" %>
<tr>
    <th><nobr>Setup guides:</nobr></th>
    <td>
        <span class="smallNote">
            <a href="https://github.com/OctopusDeploy/teamcity-oidc-plugin/blob/main/docs/aws.md" target="_blank" rel="noopener">AWS</a> &middot;
            <a href="https://github.com/OctopusDeploy/teamcity-oidc-plugin/blob/main/docs/azure.md" target="_blank" rel="noopener">Azure</a> &middot;
            <a href="https://github.com/OctopusDeploy/teamcity-oidc-plugin/blob/main/docs/artifactory.md" target="_blank" rel="noopener">JFrog Artifactory</a> &middot;
            <a href="https://github.com/OctopusDeploy/teamcity-oidc-plugin/blob/main/docs/octopus-deploy.md" target="_blank" rel="noopener">Octopus Deploy</a>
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
            title.text('OIDC Identity Token').show();
        }
        $j('#displayName').attr('placeholder', 'e.g. Octopus production');
        $j('#token_variable_name').attr('placeholder', 'jwt.token');
    });
</script>
