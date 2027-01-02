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

    public function deserializationBase64Reachable()
    {
        // ruleid: audit.php.deserialization-taint
        unserialize(base64_decode($_COOKIE['s']));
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

    public function uploadMimeOnlyCheck()
    {
        $dst = "/var/www/up/" . $_FILES['f']['name'];
        if (in_array($_FILES['f']['type'], ['image/jpeg'])) {
            // ruleid: audit.php.upload-unrestricted
            move_uploaded_file($_FILES['f']['tmp_name'], $dst);
        }
    }

    public function uploadEarlyReturnCheck()
    {
        $ext = pathinfo($_FILES['f']['name'], PATHINFO_EXTENSION);
        if (!in_array($ext, ['jpg', 'png'])) {
            return;
        }
        // ruleid: audit.php.upload-unrestricted
        move_uploaded_file($_FILES['f']['tmp_name'], "/var/www/up/" . $_FILES['f']['name']);
    }

    public function pathTargetReachable()
    {
        $fixed = "/var/www/fixed.txt";
        // ruleid: audit.php.path-traversal-taint
        copy($fixed, $_GET['dst']);
        // ruleid: audit.php.path-traversal-taint
        rename($fixed, $_GET['dst']);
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

class FrameworkDemo
{
    public function laravelInputSql($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->input('id'));
    }

    public function laravelAllCommand()
    {
        // ruleid: audit.php.command-taint
        system("echo " . $request->all());
    }

    public function laravelQuerySql($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->query('id'));
    }

    public function laravelPostSql($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->post('id'));
    }

    public function laravelFilePath()
    {
        // ruleid: audit.php.path-traversal-taint
        fopen($request->file('f'), "r");
    }

    public function laravelRouteSql($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->route('id'));
    }

    public function symfonyQuerySql($pdo, $request)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->query->get('id'));
    }

    public function symfonyRequestSql($pdo, $request)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->request->get('id'));
    }

    public function filterInputSql($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . filter_input(INPUT_GET, 'id'));
    }

    public function filterInputPostCommand()
    {
        // ruleid: audit.php.command-taint
        shell_exec("echo " . filter_input(INPUT_POST, 'cmd'));
    }

    public function laravelRawSql($pdo)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t ORDER BY " . DB::raw($_GET['sort']));
    }

    public function laravelWhereRaw($pdo)
    {
        // ruleid: audit.php.sql-taint
        DB::whereRaw("id = " . $_GET['id']);
    }

    public function laravelSelectRaw($pdo)
    {
        // ruleid: audit.php.sql-taint
        DB::selectRaw("select " . $_GET['col']);
    }

    public function laravelOrderByRaw($pdo)
    {
        // ruleid: audit.php.sql-taint
        DB::orderByRaw($_GET['sort']);
    }

    public function doctrineQuery($em)
    {
        // ruleid: audit.php.sql-taint
        $em->createQuery("SELECT u FROM User u WHERE u.name = '" . $_GET['name'] . "'");
    }

    public function pgQuery($conn)
    {
        // ruleid: audit.php.sql-taint
        pg_query($conn, "SELECT * FROM t WHERE id = " . $_GET['id']);
    }

    public function laravelHttpSsrf()
    {
        // ruleid: audit.php.ssrf-taint
        Http::get($_GET['url']);
    }

    public function guzzleSsrf($client)
    {
        // ruleid: audit.php.ssrf-taint
        $client->get($_GET['url']);
    }

    public function guzzleRequestSsrf($client)
    {
        // ruleid: audit.php.ssrf-taint
        $client->request('GET', $_GET['url']);
    }

    public function laravelRedirect()
    {
        // ruleid: audit.php.open-redirect-taint
        redirect($_GET['next']);
    }

    public function laravelAwayRedirect()
    {
        // ruleid: audit.php.open-redirect-taint
        redirect()->away($_GET['next']);
    }

    public function nonLocationHeader()
    {
        // ok: audit.php.open-redirect-taint
        header("X-Trace: " . $_GET['t']);
    }

    public function parseStrOverride()
    {
        // ruleid: audit.php.variable-override
        parse_str($_SERVER['QUERY_STRING'], $params);
    }

    public function extractOverwrite()
    {
        // ruleid: audit.php.variable-override
        extract($_GET, EXTR_OVERWRITE);
    }

    public function zipExtract($zip)
    {
        // ruleid: audit.php.path-traversal-taint
        $zip->extractTo($_GET['dir']);
    }

    public function xmlReaderXxe($reader)
    {
        // ruleid: audit.php.xxe-taint
        $reader->XML($_POST['xml']);
    }

    public function frameworkUpload($uploadedFile, $request)
    {
        // ruleid: audit.php.upload-unrestricted
        $uploadedFile->move($uploadDir, $_FILES['f']['name']);
        // ruleid: audit.php.upload-unrestricted
        $request->file('avatar')->store($_POST['path']);
    }

    public function unserializeSafeOptions()
    {
        // ok: audit.php.deserialization-taint
        unserialize($_COOKIE['session'], ["allowed_classes" => false]);
    }

    public function smartyTemplateName($smarty)
    {
        // ruleid: audit.php.path-traversal-taint
        $smarty->fetch($_GET['t']);
    }

    public function smartyStringResource($smarty)
    {
        // ruleid: audit.php.template-injection-taint
        $smarty->fetch('string:' . $_GET['t']);
    }
}

class CallUserFuncDemo
{
    public function callbackControlled()
    {
        // ruleid: audit.php.command-taint
        call_user_func($_GET['cb']);
    }

    public function dangerousCallback()
    {
        // ruleid: audit.php.command-taint
        call_user_func('system', $_GET['cmd']);
    }

    public function safeCallback()
    {
        // ok: audit.php.command-taint
        call_user_func('intval', $_GET['n']);
    }
}

class NewAuditFixtures
{
    public function commandNew()
    {
        // ruleid: audit.php.command-taint
        `$_GET['cmd']`;
        // ruleid: audit.php.command-taint
        $_GET['f']($_GET['a']);
        // ok: audit.php.command-taint
        system("ls " . escapeshellarg($_GET['dir']));
        // ok: audit.php.command-taint
        exec("ls " . escapeshellcmd($_GET['dir']));
        // ruleid: audit.php.command-taint
        array_map($_GET['cb'], $items);
        // ruleid: audit.php.command-taint
        usort($items, $_GET['cmp']);
        // ruleid: audit.php.command-taint
        forward_static_call($_GET['cb'], $_GET['arg']);
        // ruleid: audit.php.command-taint
        preg_replace('/.*/e', $_GET['code'], $subject);
        // ruleid: audit.php.command-taint
        mail('a@b.c', 's', 'm', '', $_GET['opt']);
    }

    public function sqlNew($pdo, $request)
    {
        // ruleid: audit.php.sql-taint
        $pdo->exec("DELETE FROM t WHERE id = " . $_GET['id']);
        // ok: audit.php.sql-taint
        $request->query($_GET['key']);
    }

    public function deserializationNew()
    {
        // ok: audit.php.deserialization-taint
        unserialize($_COOKIE['s'], ['allowed_classes' => false, 'max_depth' => 2]);
        // ok: audit.php.deserialization-taint
        unserialize($_COOKIE['s'], array('allowed_classes' => false, 'max_depth' => 2));
        // ruleid: audit.php.deserialization-taint
        yaml_parse($_GET['yaml']);
        // ruleid: audit.php.deserialization-taint
        unserialize(file_get_contents('php://input'));
    }

    public function xxeNotXml($model, $zip)
    {
        // ok: audit.php.xxe-taint
        $model->load($_POST);
        // ruleid: audit.php.path-traversal-taint
        $zip->open($_GET['f']);
    }

    public function xxeNew($xmlReader, $domDocument)
    {
        // ruleid: audit.php.xxe-taint
        $xmlReader->open($_GET['xml']);
        // ruleid: audit.php.xxe-taint
        $domDocument->load($_GET['xml']);
    }

    public function uploadNew()
    {
        $tmp = $_FILES['f']['tmp_name'];
        // ruleid: audit.php.upload-unrestricted
        move_uploaded_file($tmp, "/var/www/up/" . $_FILES['f']['name']);
        // ok: audit.php.upload-unrestricted
        move_uploaded_file("/tmp/fixed", "/var/www/fixed");
    }

    public function pathNew($twig)
    {
        // ruleid: audit.php.template-injection-taint
        Blade::render($_GET['tpl']);
        // ruleid: audit.php.path-traversal-taint
        $twig->render($_GET['tpl']);
    }

    public function ssrfNew()
    {
        // ruleid: audit.php.ssrf-taint
        wp_remote_get($_GET['url']);
        // ruleid: audit.php.ssrf-taint
        wp_remote_post($_GET['url']);
        // ruleid: audit.php.ssrf-taint
        wp_remote_request($_GET['url']);
        // ruleid: audit.php.ssrf-taint
        new SoapClient(null, ['location' => $_GET['loc'], 'uri' => 'urn:x']);
        // ruleid: audit.php.ssrf-taint
        Http::withHeaders(['X' => '1'])->get($_GET['url']);
        // ruleid: audit.php.ssrf-taint
        (new GuzzleHttp\Client())->get($_GET['url']);
    }

    public function redirectNew($response)
    {
        // ruleid: audit.php.open-redirect-taint
        wp_redirect($_GET['next']);
        // ruleid: audit.php.open-redirect-taint
        redirect()->to($_GET['next']);
        // ruleid: audit.php.open-redirect-taint
        redirect()->intended($_GET['next']);
        // ruleid: audit.php.open-redirect-taint
        new RedirectResponse($_GET['next']);
        // ruleid: audit.php.open-redirect-taint
        $response->headers->set('Location', $_GET['next']);
        $loc = "Location: " . $_GET['next'];
        // ruleid: audit.php.open-redirect-taint
        header($loc);
    }

    public function overrideSafe()
    {
        // ok: audit.php.variable-override
        extract($_GET, EXTR_SKIP);
        // ok: audit.php.variable-override
        extract($_GET, EXTR_PREFIX_ALL, 'p');
    }

    public function templateNotTwig($view)
    {
        // ok: audit.php.template-injection-taint
        $view->createTemplate($_GET['t']);
    }
}


class PhpFixFixtures
{
    public function commandFocus()
    {
        // ruleid: audit.php.command-taint
        create_function('$a', $_GET['code']);
        // ruleid: audit.php.command-taint
        proc_open([$_GET['cmd'], 'arg'], $descriptors, $pipes);
        // ok: audit.php.command-taint
        assert($cond, $_GET['msg']);
        // ok: audit.php.command-taint
        create_function($_GET['args'], 'return 1;');
        // ok: audit.php.command-taint
        popen("fixed", $_GET['mode']);
    }

    public function sqlNewFixes($con, $pdo)
    {
        // ruleid: audit.php.sql-taint
        $con->query("SELECT * FROM t WHERE id = " . $_GET['id']);
        // ok: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE name = " . $pdo->quote($_GET['name']));
    }

    public function requestSourcesSql($pdo, $request)
    {
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->headers->get('X-Id'));
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->cookies->get('id'));
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->files->get('f'));
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->attributes->get('id'));
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->query->all());
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->get('id'));
        // ruleid: audit.php.sql-taint
        $pdo->query("SELECT * FROM t WHERE id = " . $request->getContent());
    }

    public function xxeMore($parser, $dom)
    {
        // ruleid: audit.php.xxe-taint
        $parser->loadXML($_POST['xml']);
        // ruleid: audit.php.xxe-taint
        $dom->loadxml($_POST['xml']);
        // ruleid: audit.php.xxe-taint
        new SimpleXMLElement($_POST['xml'], LIBXML_NOENT);
        // ruleid: audit.php.xxe-taint
        XMLReader::XML($_POST['xml']);
        // ruleid: audit.php.xxe-taint
        XMLReader::open($_POST['xml']);
    }

    public function pathMore()
    {
        // ruleid: audit.php.path-traversal-taint
        file_exists($_GET['p']);
        // ruleid: audit.php.path-traversal-taint
        is_file($_GET['p']);
        // ruleid: audit.php.path-traversal-taint
        filesize($_GET['p']);
        // ruleid: audit.php.path-traversal-taint
        stat($_GET['p']);
        // ruleid: audit.php.path-traversal-taint
        $zipArchive->open($_GET['p']);
    }

    public function ssrfCurlOptions($ch)
    {
        // ruleid: audit.php.ssrf-taint
        curl_setopt_array($ch, [CURLOPT_URL => $_GET['url']]);
    }

    public function guzzleNotHttpClient($redisClient, $apiRepo)
    {
        // ok: audit.php.ssrf-taint
        $redisClient->get($_GET['url']);
        // ok: audit.php.ssrf-taint
        $redisClient->request('GET', $_GET['url']);
        // ok: audit.php.ssrf-taint
        $apiRepo->get($_GET['url']);
    }

    public function redirectMore($response)
    {
        // ruleid: audit.php.open-redirect-taint
        $response->header('Location', $_GET['next']);
        // ruleid: audit.php.open-redirect-taint
        header(sprintf("Location: %s", $_GET['next']));
        // ruleid: audit.php.open-redirect-taint
        header("Location: " . ($_GET['next'] ?: "/"));
        // ruleid: audit.php.open-redirect-taint
        header("location: " . $_GET['next']);
        $loc = "Location: " . ($_GET['next'] ?? "/");
        // ruleid: audit.php.open-redirect-taint
        header($loc);
    }

    public function uploadCopy()
    {
        $tmp = $_FILES['f']['tmp_name'];
        // ruleid: audit.php.upload-unrestricted, audit.php.path-traversal-taint
        copy($tmp, "/var/www/up/fixed.php");
        // ruleid: audit.php.upload-unrestricted, audit.php.path-traversal-taint
        copy($_FILES['f']['tmp_name'], "/var/www/up/fixed.php");
    }
}
