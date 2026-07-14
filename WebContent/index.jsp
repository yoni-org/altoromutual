<%@page import="java.io.BufferedReader"%>
<%@page import="java.io.InputStream"%>
<%@page import="java.io.InputStreamReader"%>
<%@page import="com.ibm.security.appscan.altoromutual.util.ServletUtil"%>
<%@ page language="java" contentType="text/html; charset=ISO-8859-1"
    pageEncoding="ISO-8859-1"%>

<%
/**
 This application is for demonstration use only. It contains known application security
vulnerabilities that were created expressly for demonstrating the functionality of
application security testing tools. These vulnerabilities may present risks to the
technical environment in which the application is installed. You must delete and
uninstall this demonstration application upon completion of the demonstration for
which it is intended. 

IBM DISCLAIMS ALL LIABILITY OF ANY KIND RESULTING FROM YOUR USE OF THE APPLICATION
OR YOUR FAILURE TO DELETE THE APPLICATION FROM YOUR ENVIRONMENT UPON COMPLETION OF
A DEMONSTRATION. IT IS YOUR RESPONSIBILITY TO DETERMINE IF THE PROGRAM IS APPROPRIATE
OR SAFE FOR YOUR TECHNICAL ENVIRONMENT. NEVER INSTALL THE APPLICATION IN A PRODUCTION
ENVIRONMENT. YOU ACKNOWLEDGE AND ACCEPT ALL RISKS ASSOCIATED WITH THE USE OF THE APPLICATION.

IBM AltoroJ
(c) Copyright IBM Corp. 2008, 2013 All Rights Reserved.
*/
%> 
    
<jsp:include page="header.jspf"/>

<div id="wrapper" style="width: 99%;">
	<jsp:include page="toc.jspf"/>
    <td valign="top" colspan="3" class="bb">
		<%		
		java.lang.String content = request.getParameter("content");
		if (content == null)
			content = "default.htm";
		else
			content = request.getParameter("content");

		// Allow-list the file name to prevent command injection / path traversal when used below.
		// Only permit simple file names under /static with expected extensions.
		if (!content.matches("^[A-Za-z0-9._-]+\\.(?:htm|html)$")) {
			throw new IllegalArgumentException("Unauthorized content: " + content);
		}
		
		if (ServletUtil.isAppPropertyTrue("advancedStaticPageProcessing")){
			// Read the requested static page directly from disk rather than invoking an OS shell.
			// This breaks the taint flow (request parameter -> OS command) and prevents command injection.
			String basePath = request.getSession().getServletContext().getRealPath("/static");
			java.nio.file.Path base = java.nio.file.Paths.get(basePath).normalize();
			java.nio.file.Path filePath = base.resolve(content).normalize();
			if (!filePath.startsWith(base)) {
				throw new IllegalArgumentException("Unauthorized content path");
			}

	        %>

	        <%  try { %>
	                <%
	                String text = new String(java.nio.file.Files.readAllBytes(filePath), java.nio.charset.StandardCharsets.ISO_8859_1);
				%>
				<%=text %>
			<%  } catch (Exception e) { %>
				<%-- Avoid exposing internal error details to the client (CWE-209). --%>
				<p>Failed to load content.</p>
	 		<% } %>
		<% 
		} else {
			content = "static/"+content;
		%>
		
		<%  try { %>
			<jsp:include page="<%= content %>"/>
		<%  } catch (Exception e) { %>
			<%-- Avoid exposing internal error details to the client (CWE-209). --%>
			<p>Failed to load content.</p>
 		<% } 
		}%>
    </td>
	
</div>

<jsp:include page="footer.jspf"/>