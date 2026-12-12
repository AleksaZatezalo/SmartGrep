<?php

function ping_host() {
    $host = $_GET['host'];
    return shell_exec('ping -c 1 ' . $host);
}

function trace_host() {
    $host = $_GET['host'];
    if (!ctype_alnum($host)) {
        http_response_code(400);
        return '';
    }
    return shell_exec('traceroute ' . $host);
}

function show_page() {
    $page = $_GET['page'];
    include 'pages/' . $page . '.php';
}

function show_section() {
    $allowed = ['home', 'about', 'contact'];
    $section = $_GET['section'];
    if (!in_array($section, $allowed, true)) {
        http_response_code(404);
        return;
    }
    include 'pages/' . $section . '.php';
}

function greet() {
    echo 'Hello ' . $_GET['name'];
}

function greet_escaped() {
    echo 'Hello ' . htmlspecialchars($_GET['name'], ENT_QUOTES, 'UTF-8');
}
