<?php

function find($db, $request)
{
    $name = $_GET['name'];
    // ruleid: php-sql-injection
    mysqli_query($db, "SELECT * FROM products WHERE name = '$name'");
    // ruleid: php-sql-injection
    $db->query("SELECT * FROM products WHERE name = '" . $_POST['name'] . "'");
    // ruleid: php-sql-injection
    DB::select("SELECT * FROM products WHERE name = '" . $request->input('name') . "'");
    // ok: php-sql-injection
    DB::select('SELECT * FROM products WHERE name = ?', [$request->input('name')]);
    $id = intval($_GET['id']);
    // ok: php-sql-injection
    mysqli_query($db, "SELECT * FROM products WHERE id = $id");
    $safe = mysqli_real_escape_string($db, $_GET['name']);
    // ok: php-sql-injection
    mysqli_query($db, "SELECT * FROM products WHERE name = '$safe'");
}

function run()
{
    // ruleid: php-command-injection
    shell_exec('ping -c 1 ' . $_GET['host']);
    // ok: php-command-injection
    shell_exec('ping -c 1 ' . escapeshellarg($_GET['host']));
    // ruleid: php-code-injection
    eval($_POST['code']);
    // ok: php-code-injection
    eval('return 1;');
}

function files()
{
    // ruleid: php-file-inclusion
    include($_GET['page'] . '.php');
    // ok: php-file-inclusion
    include(basename($_GET['page']) . '.php');
    // ruleid: php-path-traversal
    file_get_contents('/data/' . $_GET['file']);
    // ok: php-path-traversal
    file_get_contents('/data/' . basename($_GET['file']));
    // ruleid: php-unsafe-deserialization
    unserialize($_COOKIE['cart']);
    // ok: php-unsafe-deserialization
    unserialize($_COOKIE['cart'], ['allowed_classes' => false]);
}

function fetch($curl)
{
    // ruleid: php-server-side-request
    curl_setopt($curl, CURLOPT_URL, $_GET['address']);
    // ok: php-server-side-request
    curl_setopt($curl, CURLOPT_URL, 'https://api.example.com/products/' . $_GET['id']);
    // ruleid: php-tls-not-checked
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, false);
    // ok: php-tls-not-checked
    curl_setopt($curl, CURLOPT_SSL_VERIFYPEER, true);
}

function page($password, $token)
{
    // ruleid: php-cross-site-scripting
    echo 'Hello ' . $_GET['name'];
    // ok: php-cross-site-scripting
    echo 'Hello ' . htmlspecialchars($_GET['name']);
    // ruleid: php-open-redirect
    header('Location: ' . $_GET['next']);
    // ok: php-open-redirect
    header('Location: /products?id=' . $_GET['id']);
    // ruleid: php-weak-password-hash
    md5($password);
    // ok: php-weak-password-hash
    md5($token);
}

function checked($database) {
    $order = $_GET["order"];
    if (!in_array($order, ["name", "price"], true)) {
        return;
    }
    // ok: php-sql-injection
    $database->query("SELECT * FROM products ORDER BY " . $order);
    $name = $_GET["name"];
    if (!preg_match('/^[a-z]+$/', $name)) {
        return;
    }
    // ok: php-path-traversal
    readfile("pictures/" . $name);
}
