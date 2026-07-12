<%@ page import="org.apache.commons.text.StringEscapeUtils" %>
<%@ page language="java" contentType="application/json; charset=ISO-8859-1" pageEncoding="ISO-8859-1"%>

{
	"HostName": "<%= StringEscapeUtils.escapeEcmaScript(StringEscapeUtils.escapeHtml4(request.getParameter("HostName"))) %>",
	"HostStatus": "OK"
}