<%@ page import="org.owasp.encoder.Encode" %>
<%@ page language="java" contentType="application/json; charset=ISO-8859-1" pageEncoding="ISO-8859-1"%>

<%
	String hostNameParam = request.getParameter("HostName");
	String safeHostName = Encode.forHtmlContent(hostNameParam == null ? "" : hostNameParam);
%>
{
	"HostName": "<%= safeHostName %>",
	"HostStatus": "OK"
}