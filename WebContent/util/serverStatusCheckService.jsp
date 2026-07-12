<%@ page import="org.apache.commons.text.StringEscapeUtils" %>
<%@ page language="java" contentType="application/json; charset=ISO-8859-1" pageEncoding="ISO-8859-1"%>

{
	"HostName": "<%= StringEscapeUtils.escapeJson(request.getParameter("HostName")) %>",
	"HostStatus": "OK"
}