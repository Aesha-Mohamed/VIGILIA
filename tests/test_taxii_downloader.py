from src import threat_feed_manager


def test_download_taxii21_objects_handles_pagination(monkeypatch):
    """The TAXII downloader should retrieve and combine all pages."""

    # Simulate the first TAXII page, which indicates another page exists.
    first_page = {
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--page-1",
                "pattern": "[ipv4-addr:value = '185.225.19.240']"
            }
        ],
        "more": True,
        "next": "test-next-token"
    }

    # Simulate the final TAXII page.
    second_page = {
        "objects": [
            {
                "type": "indicator",
                "id": "indicator--page-2",
                "pattern": "[url:value = 'https://example.com/login']"
            }
        ],
        "more": False
    }

    # Track requests so we can verify that the next token is used.
    requests_made = []

    class FakeResponse:
        """A minimal response object that imitates requests.Response."""

        def __init__(self, page):
            self.page = page
            self.headers = {
                "Content-Type": "application/taxii+json; version=2.1"
            }

        def raise_for_status(self):
            pass

        def iter_content(self, chunk_size=8192):
            import json

            # Return the simulated JSON response as bytes.
            yield json.dumps(self.page).encode("utf-8")

        def close(self):
            pass

    def fake_get(url, **kwargs):
        """Return the appropriate page based on the request parameters."""

        requests_made.append(kwargs)

        if len(requests_made) == 1:
            return FakeResponse(first_page)

        return FakeResponse(second_page)

    # Replace requests.get so the test does not make a real network request.
    monkeypatch.setattr(
        threat_feed_manager.requests,
        "get",
        fake_get
    )

    # Define a minimal TAXII feed configuration.
    feed = {
        "id": "dphish_taxii",
        "format": "taxii_21",
        "url": "https://example.com/taxii/objects/"
    }

    # Run the downloader.
    result = threat_feed_manager.download_taxii21_objects(feed)

    # Verify that both pages were downloaded.
    assert result["pages_downloaded"] == 2

    # Verify that the objects from both pages were combined.
    assert result["objects_downloaded"] == 2
    assert len(result["objects"]) == 2

    # Verify that the second request used the pagination token.
    assert requests_made[0]["params"] == {}
    assert requests_made[1]["params"] == {
        "next": "test-next-token"
    }