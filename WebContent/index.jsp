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
		if (content == null) {
			content = "default.htm";
		} else {
			// Prevent command/path injection by only allowing known static content files.
			// This value is later used to build an OS command (advancedStaticPageProcessing)
			// or as a jsp:include path.
			java.util.Set<String> safeContents = new java.util.HashSet<String>();
			safeContents.add("default.htm");
			safeContents.add("index.htm");
			safeContents.add("about.htm");
			safeContents.add("privacy.htm");
			safeContents.add("security.htm");
			safeContents.add("personal.htm");
			safeContents.add("business.htm");
			safeContents.add("inside.htm");
			// Allow nested static paths referenced by the site (e.g., press releases under pr/)
			safeContents.add("inside_about.htm");
			safeContents.add("inside_contact.htm");
			safeContents.add("inside_jobs.htm");
			safeContents.add("pr/20061109.htm");
			safeContents.add("pr/20061005.htm");
			safeContents.add("pr/20060928.htm");
			safeContents.add("pr/20060921.htm");
			safeContents.add("pr/20060817.htm");
			safeContents.add("pr/20060720.htm");
			safeContents.add("pr/20060518.htm");
			safeContents.add("pr/20060413.htm");

			if (!safeContents.contains(content)) {
				throw new IllegalArgumentException("Unauthorized content: " + content);
			}
		}
		
		if (ServletUtil.isAppPropertyTrue("advancedStaticPageProcessing")){
			String path  = request.getSession().getServletContext().getRealPath("/static");

	        %>

	        <%  try { %>
	                <%
	                 String text = "";
	                 String command = "";
					 String shell = "";
					 String shellarg = "";
					 
	                 if(System.getProperty("os.name").toLowerCase().contains("windows"))
	                 {
	                	 shell = "cmd";
	                	 shellarg = "/c";
	                	 command = "type \"" + path + "\\" + content + "\"";
	                 }
	                 else
	                 {
	                	 shell = "bash";
	                	 shellarg = "-c";
	                	 command = "cat '" + path + "/" + content +"'";
	                 }

	                 Process proc = Runtime.getRuntime().exec(new String[] {shell, shellarg, command});
	                 InputStream is = null;
	                 int exitVal = 0;
	                 try
	                 {
	                         exitVal = proc.exitValue();
	                 }
	                 catch(Exception e){}

	                 if(exitVal != 0)
	                 {
	                         is = proc.getErrorStream();
	                 }
	                 else
	                 {
	                         is = proc.getInputStream();
	                 }

					InputStreamReader isr = new InputStreamReader(is);
					BufferedReader br = new BufferedReader(isr);
					String line;
					while ((line = br.readLine()) != null) {
						text += line + "\n";
					}

				%>
				<%=text %>
			<%  } catch (Exception e) { %>
				<%-- Avoid leaking internal exception details to users (CWE-209). Log server-side instead. --%>
				<%
					getServletContext().log("Error rendering static content", e);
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
			<%-- Avoid leaking internal exception details to users (CWE-209). Log server-side instead. --%>
			<%
				getServletContext().log("Error including static content: " + content, e);
			%>
			<p>Failed to load content.</p>
 		<% } 
		}%>
    </td>
	
</div>

<jsp:include page="footer.jspf"/>