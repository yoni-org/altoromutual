<%@ page language="java" contentType="text/html; charset=ISO-8859-1" pageEncoding="ISO-8859-1"%>

{
	"HostName": "<%=org.apache.commons.text.StringEscapeUtils.escapeJson(org.apache.commons.lang3.StringUtils.defaultString(org.apache.commons.lang3.StringUtils.replaceChars(request.getParameter("HostName"), "\r\n\t\"\\", ""))))%>",
	"HostStatus": "OK"
}