"""
Ivanti Security Advisory Scraper
==================================

Finds CVE mentions in Ivanti's official "Security Advisory" blog feed.

Ivanti publishes a blog post for every Patch Tuesday (and for out-of-band
fixes) that links to the individual advisories on the Ivanti Innovators
Hub (hub.ivanti.com, formerly forums.ivanti.com). The advisory links usually
carry the CVE IDs in their URL slug, for example
``.../Security-Advisory-Ivanti-Virtual-Traffic-Manager-CVE-2026-141275-...``.

History: until December 2026 this scraper read the forum topic page
``forums.ivanti.com/s/topic/0TO2J000000AP7XWAY/security-advisories``.
Ivanti moved its forums to hub.ivanti.com and that topic now returns 404.
The Hub is a JavaScript-rendered Salesforce site, so a plain HTTP fetch
shows no advisories there. The blog RSS feed is static XML on
www.ivanti.com and lists every advisory post with its links.

Known gap: an advisory titled "Multiple CVEs" does not put its CVE IDs in
the link, so those IDs are only found if the post text names them.

Author: rogolabs.net
"""

import logging
import re
from typing import Iterator

import requests
from bs4 import BeautifulSoup
from defusedxml import ElementTree as ET

from src.discovery.base import DiscoveryError, DiscoveryResult
from src.discovery.vendors.base import BaseVendorScraper

logger = logging.getLogger(__name__)

IVANTI_ADVISORY_FEED_URL = "https://www.ivanti.com/blog/topics/security-advisory/rss"

# CVE-YYYY-NNNN+ that stops at the first non-digit. URL slugs put IDs next to
# each other with hyphens ("...-CVE-2026-1234-CVE-2026-5678"), where the
# word-boundary pattern in BaseVendorScraper also works, but this one also
# matches IDs glued to letters or underscores.
_CVE_IN_TEXT = re.compile(r"CVE-\d{4}-\d{4,}(?!\d)", re.IGNORECASE)


class IvantiScraper(BaseVendorScraper):
    """
    Scraper for Ivanti security advisories, via the Ivanti blog RSS feed.

    For each post in the feed, CVE IDs are taken from:
      * the URLs and text of every link in the post (the advisory links on
        hub.ivanti.com name the CVEs in their slug), and
      * the post title and text.

    The evidence URL is the advisory link the CVE was found in, or the blog
    post itself when the CVE was only named in the post text.

    Confidence: 0.88 (vendor source; unchanged from the old forum scraper)
    """

    def __init__(self, enabled: bool = True) -> None:
        """
        Initialize the Ivanti scraper.

        Args:
            enabled: Whether this scraper is active
        """
        super().__init__(
            name="Ivanti",
            base_url=IVANTI_ADVISORY_FEED_URL,
            confidence=0.88,
            enabled=enabled,
        )
        self.session.headers["Accept"] = (
            "application/rss+xml,application/xml;q=0.9,text/xml;q=0.8,*/*;q=0.5"
        )

    def discover(self) -> Iterator[DiscoveryResult]:
        """
        Discover CVEs from the Ivanti security advisory feed.

        Yields:
            DiscoveryResult for each unique CVE found

        Raises:
            DiscoveryError: If the feed cannot be fetched or parsed
        """
        try:
            xml_text = self._fetch_feed()
            if not xml_text.strip():
                self.logger.warning("Ivanti advisory feed returned an empty body")
                return

            items = self._parse_feed(xml_text)
            self.logger.info(f"Ivanti advisory feed has {len(items)} posts")

            seen: set[str] = set()
            for item in items:
                for cve_id, evidence_url, context in self._cves_from_item(item):
                    if cve_id in seen:
                        continue
                    seen.add(cve_id)
                    yield DiscoveryResult(
                        cve_id=cve_id,
                        source_type=self.source_type,
                        source_name=self.name,
                        evidence_url=evidence_url,
                        confidence=self.confidence,
                        context=context,
                        raw_data={
                            "post_title": item["title"],
                            "post_url": item["link"],
                            "published": item["pub_date"],
                        },
                    )

            self.logger.info(f"Found {len(seen)} CVEs in Ivanti advisory feed")

        except DiscoveryError:
            raise
        except Exception as e:
            self.logger.error(f"Unexpected error in Ivanti discovery: {e}")
            raise DiscoveryError(
                self.name,
                f"Unexpected error during discovery: {e}",
                e,
            )

    def _fetch_feed(self) -> str:
        """Fetch the RSS feed as text (raises DiscoveryError on HTTP errors)."""
        self._wait_for_rate_limit()
        try:
            response = self.session.get(self.base_url, timeout=30, allow_redirects=True)
            response.raise_for_status()
            return response.text or ""
        except requests.RequestException as e:
            self.logger.error(f"Failed to fetch Ivanti feed {self.base_url}: {e}")
            raise DiscoveryError(self.name, f"Failed to fetch feed: {e}", e)

    def _parse_feed(self, xml_text: str) -> list[dict[str, str]]:
        """
        Parse RSS 2.0 XML into a list of posts.

        Returns:
            One dict per <item> with title, link, pub_date and description
            (the description is HTML, already unescaped by the XML parser).

        Raises:
            DiscoveryError: If the body is not parseable XML
        """
        try:
            root = ET.fromstring(xml_text.encode("utf-8"))
        except ET.ParseError as e:
            raise DiscoveryError(self.name, f"Ivanti feed is not valid XML: {e}", e)

        return [
            {
                "title": (node.findtext("title") or "").strip(),
                "link": (node.findtext("link") or "").strip(),
                "pub_date": (node.findtext("pubDate") or "").strip(),
                "description": node.findtext("description") or "",
            }
            for node in root.iter("item")
        ]

    def _cves_from_item(self, item: dict[str, str]) -> Iterator[tuple[str, str, str]]:
        """
        Yield (cve_id, evidence_url, context) for every CVE in one post.

        Advisory links come first so a CVE gets the most specific evidence
        URL available; the caller skips a CVE it has already yielded.
        """
        post_url = item["link"] or self.base_url
        soup = BeautifulSoup(item["description"], "html.parser")

        for anchor in soup.find_all("a", href=True):
            href = str(anchor["href"]).strip()
            link_text = anchor.get_text(" ", strip=True)
            for cve_id in self._find_cves(f"{href} {link_text}"):
                context = f"{item['title']}: {link_text or href}"
                yield cve_id, href, context[:300]

        body_text = soup.get_text(" ", strip=True)
        for cve_id in self._find_cves(f"{item['title']} {body_text}"):
            yield cve_id, post_url, self._context_around(body_text, cve_id, item)

    @staticmethod
    def _find_cves(text: str) -> list[str]:
        """Return unique, upper-cased CVE IDs in order of first appearance."""
        return list(dict.fromkeys(m.upper() for m in _CVE_IN_TEXT.findall(text)))

    @staticmethod
    def _context_around(body_text: str, cve_id: str, item: dict[str, str]) -> str:
        """Return the post title plus up to ~200 characters around the CVE."""
        idx = body_text.upper().find(cve_id)
        if idx == -1:
            return item["title"][:300]
        start = max(0, idx - 100)
        snippet = body_text[start : idx + len(cve_id) + 100]
        return f"{item['title']}: {snippet}"[:300]
