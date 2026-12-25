using System.Data.SqlClient;
using System.Diagnostics;
using System.DirectoryServices;
using System.IO;
using System.Net.Http;
using System.Runtime.Serialization.Formatters.Binary;
using System.Xml;
using Microsoft.AspNetCore.Html;
using Microsoft.AspNetCore.Mvc;
using Newtonsoft.Json;

public class ShopController : Controller
{
    private readonly SqlConnection connection;
    private readonly HttpClient client;
    private readonly ShopContext shop;

    [HttpGet("products")]
    public IActionResult Find(string name, int page)
    {
        // ruleid: csharp-sql-injection
        var bad = new SqlCommand("SELECT * FROM products WHERE name = '" + name + "'", connection);
        // ruleid: csharp-sql-injection
        shop.Products.FromSqlRaw($"SELECT * FROM products WHERE name = '{name}'");
        // ok: csharp-sql-injection
        shop.Products.FromSqlRaw("SELECT * FROM products WHERE name = {0}", name);
        // ok: csharp-sql-injection
        var good = new SqlCommand("SELECT * FROM products LIMIT " + page, connection);
        return View();
    }

    public void Run()
    {
        // ruleid: csharp-command-injection
        Process.Start("cmd.exe", "/c ping " + Request.Query["host"]);
        // ok: csharp-command-injection
        Process.Start("cmd.exe", "/c dir");
        // ruleid: csharp-unsafe-deserialization
        new BinaryFormatter().Deserialize(Request.Body);
        // ok: csharp-unsafe-deserialization
        new BinaryFormatter().Deserialize(System.IO.File.OpenRead("cart"));
    }

    [HttpGet("file")]
    public string Read(string file)
    {
        // ruleid: csharp-path-traversal
        File.ReadAllText(Path.Combine("data", file));
        // ok: csharp-path-traversal
        return File.ReadAllText(Path.Combine("data", Path.GetFileName(file)));
    }

    [HttpGet("fetch")]
    public void Fetch(string address)
    {
        // ruleid: csharp-server-side-request
        client.GetStringAsync(address);
        // ok: csharp-server-side-request
        client.GetStringAsync("https://api.example.com/products/" + address);
        var handler = new HttpClientHandler();
        // ruleid: csharp-tls-not-checked
        handler.ServerCertificateCustomValidationCallback = (message, certificate, chain, errors) => true;
        // ok: csharp-tls-not-checked
        handler.CheckCertificateRevocationList = true;
    }

    [HttpGet("page")]
    public IActionResult Page(string name, string next)
    {
        // ruleid: csharp-cross-site-scripting
        var bad = new HtmlString("<h1>" + name + "</h1>");
        // ok: csharp-cross-site-scripting
        var good = new HtmlString("<h1>" + HtmlEncoder.Default.Encode(name) + "</h1>");
        if (name == null)
        {
            // ruleid: csharp-open-redirect
            return Redirect(next);
        }
        // ok: csharp-open-redirect
        return Redirect("/products/" + name);
    }

    [HttpGet("login")]
    public IActionResult Login(string next)
    {
        if (Url.IsLocalUrl(next))
        {
            // ok: csharp-open-redirect
            return Redirect(next);
        }
        return View();
    }

    [HttpGet("people")]
    public void Search(string name)
    {
        // ruleid: csharp-ldap-injection
        var bad = new DirectorySearcher("(uid=" + name + ")");
        // ok: csharp-ldap-injection
        var good = new DirectorySearcher("(uid=anna)");
        // ruleid: csharp-xml-external-entities
        var open = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse };
        // ok: csharp-xml-external-entities
        var closed = new XmlReaderSettings { DtdProcessing = DtdProcessing.Prohibit };
        // ruleid: csharp-types-from-json
        var types = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.All };
        // ok: csharp-types-from-json
        var plain = new JsonSerializerSettings { TypeNameHandling = TypeNameHandling.None };
    }

    [HttpGet("checked")]
    public string Checked(string name)
    {
        if (!Regex.IsMatch(name, "^[a-z]+$"))
        {
            return "no";
        }
        // ok: csharp-path-traversal
        return System.IO.File.ReadAllText("pictures/" + name);
    }

    [HttpPost("upload")]
    public string Upload()
    {
        // ok: csharp-path-traversal
        using var reader = new StreamReader(Request.Body);
        // ok: csharp-xml-external-entities
        var settings = new XmlReaderSettings { DtdProcessing = DtdProcessing.Parse, XmlResolver = null };
        // ruleid: csharp-path-traversal
        using var file = new StreamReader(Request.Query["file"]);
        return reader.ReadToEnd();
    }
}
