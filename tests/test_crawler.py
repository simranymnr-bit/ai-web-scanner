from wsscan.crawler import Crawler


def test_crawler_collects_links_and_forms_and_skips_dangerous_pages(client_for, testapp_url):
    client = client_for()
    targets = Crawler(client).crawl(testapp_url + "/")
    actions = {t.action.replace(testapp_url, ""): t for t in targets}
    assert {"/search", "/item", "/greet", "/login", "/sort"} <= set(actions)
    assert not any(a.startswith("/danger") or a == "/logout" for a in actions)
    login = actions["/login"]
    assert login.testable == ["username"] and "password" not in login.defaults
    assert actions["/greet"].token_fields == ["user_token"]


def test_crawler_reads_a_fresh_token_before_every_probe(client_for, testapp_url):
    client = client_for()
    greet = next(t for t in Crawler(client).crawl(testapp_url + "/") if t.action.endswith("/greet"))
    first, second = greet.values(client), greet.values(client)
    assert first["user_token"] != second["user_token"]
    values = greet.values(client)
    values["name"] = "token-check"
    resp = greet.send(client, values)
    assert resp.status == 200 and "Hello token-check" in resp.text
