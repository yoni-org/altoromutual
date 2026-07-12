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
		
		if (ServletUtil.isAppPropertyTrue("advancedStaticPageProcessing")){
			// Avoid command execution; read the static content directly from disk with a small allow-list.
			String path  = request.getSession().getServletContext().getRealPath("/static");
			java.util.Set<String> safeContents = new java.util.HashSet<String>();
			safeContents.add("default.htm");
			safeContents.add("index.htm");
			safeContents.add("about.htm");
			if (!safeContents.contains(content)) {
				throw new IllegalArgumentException("Unauthorized content: " + content);
			}

	        %>

	        <%  try { %>
	                <%
	                 String text = "";
					java.nio.file.Path baseDir = java.nio.file.Paths.get(path).toAbsolutePath().normalize();
					java.nio.file.Path requested = baseDir.resolve(content).normalize();
					if (!requested.startsWith(baseDir)) {
						throw new IllegalArgumentException("Invalid content path");
					}
					try (InputStream is = java.nio.file.Files.newInputStream(requested);
							InputStreamReader isr = new InputStreamReader(is, java.nio.charset.StandardCharsets.ISO_8859_1);
							BufferedReader br = new BufferedReader(isr)) {
						String line;
						while ((line = br.readLine()) != null) {
							text += line + "\n";
						}
					}
				%>
				<%=text %>
			<%  } catch (Exception e) { %>
				<%
					// Avoid exposing internal exception details to the client.
					com.ibm.security.appscan.Log4AltoroJ.getInstance().logError("Failed to load content: " + e.toString());
				%>
				<p>Failed to load content.</p>
	 		<% } %>
		<% 
		} else {
			content = "static/"+content;
		%>
		
		<%  try { %>
			<jsp:include page="<%= content %>"/>
		<%  } catch (Exception e) { %>
			<%
				// Avoid exposing internal exception details to the client.
				com.ibm.security.appscan.Log4AltoroJ.getInstance().logError("Failed to include page: " + e.toString());
			%>
			<p>Failed to load content.</p>
 		<% } 
		}%>
    </td>
	
</div>

<jsp:include page="footer.jspf"/>