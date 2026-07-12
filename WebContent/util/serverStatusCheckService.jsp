<%@ page import="org.apache.commons.text.StringEscapeUtils" %>
<%@ page language="java" contentType="text/html; charset=ISO-8859-1" pageEncoding="ISO-8859-1"%>

{
	"HostName": "<%= StringEscapeUtils.escapeHtml4(String.valueOf(request.getParameter("HostName"))) %>",
	"HostStatus": "OK"
}