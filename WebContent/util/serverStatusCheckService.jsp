<%@ page language="java" contentType="application/json; charset=ISO-8859-1" pageEncoding="ISO-8859-1"%>
<%@ page import="org.owasp.encoder.Encode" %>
<%
	String hostName = request.getParameter("HostName");
	if (hostName == null) {
		hostName = "";
	}
	// Encode untrusted input for safe inclusion in a JSON string value.
	// Use a vetted encoder to prevent XSS through breaking out of the JSON string.
	hostName = Encode.forJavaScriptBlock(hostName);
%>

{
	"HostName": "<%=hostName%>",
	"HostStatus": "OK"
}