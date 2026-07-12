<%@ page language="java" contentType="application/json; charset=UTF-8" pageEncoding="UTF-8"%>
<%@ page import="org.owasp.encoder.Encode" %>

{
	"HostName": "<%= Encode.forJavaScript(Encode.forJava(request.getParameter("HostName"))) %>",
	"HostStatus": "OK"
}