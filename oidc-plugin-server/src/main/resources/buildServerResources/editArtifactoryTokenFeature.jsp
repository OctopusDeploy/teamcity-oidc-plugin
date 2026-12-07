<%@ page contentType="text/html;charset=UTF-8" pageEncoding="UTF-8" %>
<%@ include file="/include-internal.jsp"%>
<%@ taglib prefix="props" tagdir="/WEB-INF/tags/props" %>
<%@ taglib prefix="l" tagdir="/WEB-INF/tags/layout" %>
<%@ taglib prefix="c" uri="http://java.sun.com/jsp/jstl/core" %>
<%@ taglib prefix="fn" uri="http://java.sun.com/jsp/jstl/functions" %>
<%@ page import="com.octopus.teamcity.oidc.ArtifactoryConnection" %>
<%@ page import="com.octopus.teamcity.oidc.EditorSupport" %>
<%@ page import="jetbrains.buildServer.serverSide.SProject" %>
<%
    // Scriptlets compile at Java 8 source level in TC's Jasper, so they use explicit types, not var.
    final SProject artifactoryEditedProject = EditorSupport.editedProject(request.getParameter("id"));
    pageContext.setAttribute("artifactoryProjectExternalId",
            artifactoryEditedProject == null ? "" : artifactoryEditedProject.getExternalId());

    // Map views, because ${c.id} on a Map is a key lookup that every Jasper version supports.
    final java.util.List<java.util.Map<String, String>> artifactoryConnections = new java.util.ArrayList<>();
    for (final ArtifactoryConnection conn : EditorSupport.artifactoryConnectionsFor(request.getParameter("id"))) {
        final java.util.Map<String, String> view = new java.util.HashMap<>();
        view.put("id", conn.id());
        view.put("displayName", conn.displayName());
        view.put("url", conn.artifactoryUrl());
        view.put("tokenVariableName", conn.tokenVariableName());
        view.put("usernameVariableName", conn.usernameVariableName());
        artifactoryConnections.add(view);
    }
    pageContext.setAttribute("artifactoryConnections", artifactoryConnections);
%>
<link rel="stylesheet" href="${pageContext.request.contextPath}/plugins/teamcity-oidc-plugin/jwt-admin.css"/>

<l:settingsGroup title="">
    <%-- Id of the feature being edited, so the validator can skip it in the duplicate-name check (blank when adding). --%>
    <props:hiddenProperty name="self_feature_id" value="${param.featureId}"/>
    <tr id="row_connection_id">
        <th><label for="connection_id">Connection:<l:star/></label></th>
        <td>
            <c:choose>
                <c:when test="${empty artifactoryConnections}">
                    <span class="smallNote">No Artifactory (OIDC) connections are configured for this project. Create one on the project's <a href="${pageContext.request.contextPath}/admin/editProject.html?projectId=${fn:escapeXml(artifactoryProjectExternalId)}&amp;tab=oauthConnections">Connections</a> page.</span>
                </c:when>
                <c:otherwise>
                    <props:selectProperty name="connection_id">
                        <props:option value="">-- Choose a connection --</props:option>
                        <c:forEach var="c" items="${artifactoryConnections}">
                            <props:option value="${fn:escapeXml(c.id)}"
                                          selected="${propertiesBean.properties['connection_id'] == c.id}">
                                <c:out value="${c.displayName}"/>
                            </props:option>
                        </c:forEach>
                    </props:selectProperty>
                    <span class="smallNote">Create and edit connections on the project's <a href="${pageContext.request.contextPath}/admin/editProject.html?projectId=${fn:escapeXml(artifactoryProjectExternalId)}&amp;tab=oauthConnections">Connections</a> page.</span>
                    <span class="smallNote" id="artifactoryConnectionSummary"></span>
                </c:otherwise>
            </c:choose>
            <span class="error" id="error_connection_id"></span>
        </td>
    </tr>
</l:settingsGroup>

<%-- Connection metadata for the summary line, as data-* attributes to avoid inline script injection --%>
<div id="artifactoryConnectionsData" style="display:none;">
    <c:forEach var="c" items="${artifactoryConnections}">
        <span class="artifactory-connection-entry"
              data-id="${fn:escapeXml(c.id)}"
              data-url="${fn:escapeXml(c.url)}"
              data-token-variable-name="${fn:escapeXml(c.tokenVariableName)}"
              data-username-variable-name="${fn:escapeXml(c.usernameVariableName)}"></span>
    </c:forEach>
</div>

<script type="text/javascript">
    (() => {
        // Hide the empty groupingTitle row the l:settingsGroup tag always renders
        document.querySelectorAll('tr.groupingTitle').forEach(tr => {
            if (!tr.textContent.trim()) tr.style.display = 'none';
        });

        const connections = {};
        document.querySelectorAll('#artifactoryConnectionsData .artifactory-connection-entry').forEach(el => {
            connections[el.dataset.id] = el.dataset;
        });
        const select = document.getElementById('connection_id');
        const summary = document.getElementById('artifactoryConnectionSummary');
        if (!select || !summary) return;

        const refresh = () => {
            const selected = connections[select.value];
            summary.textContent = selected
                ? selected.url + ' → %' + selected.tokenVariableName + '%, %' + selected.usernameVariableName + '%'
                : '';
        };
        select.addEventListener('change', refresh);
        refresh();
    })();
</script>
