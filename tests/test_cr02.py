def test_search_treats_apostrophes_as_text_and_escapes_the_form_value(client, sign_in):
    sign_in(client)
    response = client.get("/search", query_string={"q": "Author's <b>notes</b>"})
    assert response.status_code == 200
    assert b"Author&#39;s &lt;b&gt;notes&lt;/b&gt;" in response.data
    assert b"<b>notes</b>" not in response.data

    result = client.get("/search", query_string={"q": "Forensics"})
    assert b"Hidden in Plain Sight" in result.data
