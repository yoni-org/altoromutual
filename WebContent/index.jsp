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
		
		// Enforce a strict allow-list for "content" regardless of the rendering mode.
		// This breaks command-injection and file-inclusion/path-traversal flows by ensuring only known-safe static pages are loadable.
		java.util.Set<String> allowedContent = new java.util.HashSet<String>();
		allowedContent.add("default.htm");
		allowedContent.add("personal.htm");
		allowedContent.add("business.htm");
		allowedContent.add("inside.htm");
		allowedContent.add("privacy.htm");
		allowedContent.add("security.htm");
		allowedContent.add("personal_deposit.htm");
		allowedContent.add("personal_checking.htm");
		allowedContent.add("personal_loans.htm");
		allowedContent.add("personal_cards.htm");
		allowedContent.add("personal_investments.htm");
		allowedContent.add("personal_other.htm");
		allowedContent.add("business_deposit.htm");
		allowedContent.add("business_lending.htm");
		allowedContent.add("business_cards.htm");
		allowedContent.add("business_insurance.htm");
		allowedContent.add("business_retirement.htm");
		allowedContent.add("business_other.htm");
		allowedContent.add("inside_about.htm");
		allowedContent.add("inside_community.htm");
		allowedContent.add("inside_careers.htm");
		allowedContent.add("inside_investor.htm");
		allowedContent.add("inside_press.htm");
		allowedContent.add("inside_executives.htm");
		allowedContent.add("inside_contact.htm");
		allowedContent.add("inside_jobs.htm");
		allowedContent.add("inside_benefits.htm");
		allowedContent.add("inside_internships.htm");
		allowedContent.add("inside_volunteering.htm");
		allowedContent.add("inside_trainee.htm");
		// press release pages under static/pr/
		allowedContent.add("pr/20061109.htm");
		allowedContent.add("pr/20061005.htm");
		allowedContent.add("pr/20060928.htm");
		allowedContent.add("pr/20060921.htm");
		allowedContent.add("pr/20060817.htm");
		allowedContent.add("pr/20060720.htm");
		allowedContent.add("pr/20060518.htm");
		allowedContent.add("pr/20060413.htm");

		String requested = content;
		if (requested == null || requested.trim().isEmpty()) {
			requested = "default.htm";
		}
		while (requested.startsWith("/")) {
			requested = requested.substring(1);
		}
		if (!allowedContent.contains(requested)) {
			requested = "default.htm";
		}

		if (ServletUtil.isAppPropertyTrue("advancedStaticPageProcessing")){
			String path  = request.getSession().getServletContext().getRealPath("/static");

	        %>

	        <%  try { %>
	                <%
	                 // Secure: do NOT spawn a shell or execute OS commands with user-controlled input.
	                 // Read the requested static file directly from disk, restricted to an allow-listed path under /static.
	                 String text = "";

	                 java.io.File baseDir = new java.io.File(path);
	                 java.io.File target = new java.io.File(baseDir, requested);
	                 String baseCanonical = baseDir.getCanonicalPath();
	                 String targetCanonical = target.getCanonicalPath();
	                 if (!targetCanonical.startsWith(baseCanonical + java.io.File.separator)) {
	                	 throw new IllegalArgumentException("Invalid content");
	                 }

	                 // Limit resource usage to avoid DoS (e.g., extremely large files / unbounded reads)
	                 final int MAX_CHARS = 200_000; // ~200KB
	                 int totalChars = 0;
	                 StringBuilder sb = new StringBuilder();

	                 java.io.BufferedReader br = new java.io.BufferedReader(
	                 		 new java.io.InputStreamReader(new java.io.FileInputStream(target), "ISO-8859-1"));
	                 try {
	                	 String line;
	                	 while ((line = br.readLine()) != null) {
	                		 totalChars += line.length() + 1;
	                		 if (totalChars > MAX_CHARS) {
	                			 throw new IllegalArgumentException("Requested content too large");
	                		 }
	                		 sb.append(line).append('\n');
	                	 }
	                 } finally {
	                	 try { br.close(); } catch (Exception ignore) {}
	                 }
	                 text = sb.toString();

				%>
				<%=text %>
			<%  } catch (Exception e) { %>
				<%-- Avoid leaking internal error details to the client; log server-side instead. --%>
				<%
					String safeRequestedForLog = requested.replaceAll("[\\r\\n\\t]", "_");
					application.log("Failed to load requested static content: " + safeRequestedForLog, e);
				%>
				<p>Failed to load the requested content.</p>
	 		<% } %>
		<% 
		} else {
			content = "static/" + requested;
		%>
		
		<%  try { %>
			<jsp:include page="<%= content %>"/>
		<%  } catch (Exception e) { %>
			<%-- Avoid leaking internal error details to the client; log server-side instead. --%>
			<%
				String safeRequestedForLog = (requested == null) ? "null" : requested.replaceAll("[\\r\\n\\t]", "_");
				application.log("Failed to include requested content for parameter 'content': " + safeRequestedForLog, e);
			%>
			<p>Failed to load the requested content.</p>
 		<% } 
		}%>
    </td>
	
</div>

<jsp:include page="footer.jspf"/>