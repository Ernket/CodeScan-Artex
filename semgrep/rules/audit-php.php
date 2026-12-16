<?php

class Demo
{
    public function reachable()
    {
        // ruleid: audit.php.command-taint
        system($_GET['cmd']);
    }

    public function evalReachable()
    {
        // ruleid: audit.php.command-taint
        eval($_POST['code']);
    }

    public function sanitized()
    {
        $id = intval($_GET['id']);
        // ok: audit.php.command-taint
        system("ls /tmp/" . $id);
    }

    public function includeReachable()
    {
        $page = $_REQUEST['page'];
        // ruleid: audit.php.lfi-taint
        include($page . ".php");
    }

    public function includeFixed()
    {
        // ok: audit.php.lfi-taint
        include("pages/home.php");
    }

    public function sqlReachable($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $_GET['id']);
    }

    public function sqlFixed($pdo)
    {
        $id = intval($_GET['id']);
        // ok: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $id);
    }

    public function ssrfReachable()
    {
        $url = $_GET['url'];
        // ruleid: audit.php.ssrf-taint
        curl_exec(curl_init($url));

        // ruleid: audit.php.ssrf-taint
        get_headers($_GET['u']);
    }

    public function ssrfFixed()
    {
        // ok: audit.php.ssrf-taint
        curl_exec(curl_init("https://api.internal/health"));
    }

    public function pathReachable()
    {
        // ruleid: audit.php.path-traversal-taint
        file_get_contents($_GET['path']);
    }

    public function pathFixed()
    {
        // ok: audit.php.path-traversal-taint
        file_get_contents("/var/www/fixed.conf");
    }

    public function deserializationReachable()
    {
        // ruleid: audit.php.deserialization-taint
        unserialize($_COOKIE['session']);
    }

    public function deserializationFixed()
    {
        // ok: audit.php.deserialization-taint
        unserialize('a:1:{i:0;i:1;}');
    }

    public function xxeReachable($dom)
    {
        // ruleid: audit.php.xxe-taint
        $dom->loadXML($_POST['xml']);
    }

    public function xxeFixed($dom)
    {
        // ok: audit.php.xxe-taint
        $dom->loadXML('<root/>');
    }

    public function sstiReachable($twig)
    {
        // ruleid: audit.php.template-injection-taint
        $twig->createTemplate($_GET['t']);
    }

    public function sstiFixed($twig)
    {
        // ok: audit.php.template-injection-taint
        $twig->createTemplate('Hello {{ name }}');
    }

    public function redirectReachable()
    {
        // ruleid: audit.php.open-redirect-taint
        header("Location: " . $_GET['next']);
    }

    public function redirectFixed()
    {
        // ok: audit.php.open-redirect-taint
        header("Location: /dashboard");
    }

    public function overrideReachable()
    {
        // ruleid: audit.php.variable-override
        extract($_GET);
    }

    public function overrideFixed()
    {
        // ok: audit.php.variable-override
        extract(["a" => 1]);
    }

    public function upload()
    {
        // ruleid: audit.php.upload-unrestricted
        move_uploaded_file($_FILES['f']['tmp_name'], "/var/www/up/" . $_FILES['f']['name']);
    }
}

class WpDemo
{
    public function wpdbReachable($wpdb)
    {
        // ruleid: audit.php.sql-taint
        $wpdb->get_results("SELECT * FROM t WHERE id = " . $_GET['id']);
    }

    public function wpdbSafe($wpdb)
    {
        // ok: audit.php.sql-taint
        $wpdb->get_results("SELECT * FROM t WHERE id = 1");
    }
}
