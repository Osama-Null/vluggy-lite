"""
Deep Crawler for CTF Knowledge Base
Inspired by SpyHunt/Gsec architecture
"""

import os
import re
import time
import hashlib
import logging
from urllib.parse import urljoin, urlparse
from typing import Optional, List, Dict, Set, Any
from dataclasses import dataclass, field
from concurrent.futures import ThreadPoolExecutor, as_completed
from collections import deque

import requests
from bs4 import BeautifulSoup

from config import CTF_SOURCES, PRIMITIVE_PATTERNS, CTF_CATEGORIES

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.FileHandler('/opt/mcp-kali/logs/crawler.log'),
        logging.StreamHandler()
    ]
)
logger = logging.getLogger(__name__)


@dataclass
class CrawlResult:
    """Result of crawling a single page"""
    url: str
    title: str
    content: str
    links: List[str] = field(default_factory=list)
    category: Optional[str] = None
    primitives: List[str] = field(default_factory=list)
    tools: List[str] = field(default_factory=list)
    ctf_name: Optional[str] = None
    ctf_year: Optional[int] = None
    depth: int = 0
    success: bool = True
    error: Optional[str] = None


class DeepCrawler:
    """
    Recursive deep crawler with:
    - Rate limiting
    - Depth control
    - Duplicate detection
    - Pattern matching for CTF primitives
    - Multi-threaded crawling
    """
    
    def __init__(
        self,
        max_workers: int = 5,
        default_rate_limit: float = 1.0,
        user_agent: str = "VluggyBot/1.0 (CTF Knowledge Crawler)"
    ):
        self.max_workers = max_workers
        self.default_rate_limit = default_rate_limit
        self.session = requests.Session()
        self.session.headers.update({
            "User-Agent": user_agent,
            "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
            "Accept-Language": "en-US,en;q=0.5",
        })
        
        # Track visited URLs to avoid duplicates
        self.visited: Set[str] = set()
        self.visited_hashes: Set[str] = set()  # Content hashes
        
        # Rate limiting per domain
        self.last_request_time: Dict[str, float] = {}
        
        # Results storage
        self.results: List[CrawlResult] = []
        
    def _get_domain(self, url: str) -> str:
        """Extract domain from URL"""
        return urlparse(url).netloc
    
    def _rate_limit(self, url: str, rate: float):
        """Enforce rate limiting per domain"""
        domain = self._get_domain(url)
        now = time.time()
        
        if domain in self.last_request_time:
            elapsed = now - self.last_request_time[domain]
            if elapsed < rate:
                time.sleep(rate - elapsed)
        
        self.last_request_time[domain] = time.time()
    
    def _content_hash(self, content: str) -> str:
        """Generate hash of content for deduplication"""
        return hashlib.md5(content.encode()).hexdigest()
    
    def _normalize_url(self, url: str) -> str:
        """Normalize URL for deduplication"""
        parsed = urlparse(url)
        # Remove fragments and trailing slashes
        return f"{parsed.scheme}://{parsed.netloc}{parsed.path.rstrip('/')}"
    
    def _extract_links(self, soup: BeautifulSoup, base_url: str) -> List[str]:
        """Extract all links from page"""
        links = []
        for a in soup.find_all('a', href=True):
            href = a['href']
            # Convert relative to absolute
            full_url = urljoin(base_url, href)
            # Only include same-domain links
            if self._get_domain(full_url) == self._get_domain(base_url):
                links.append(self._normalize_url(full_url))
        return list(set(links))
    
    def _extract_text(self, soup: BeautifulSoup) -> str:
        """Extract clean text from page"""
        # Remove script and style elements
        for element in soup(['script', 'style', 'nav', 'footer', 'header']):
            element.decompose()
        
        # Get text
        text = soup.get_text(separator='\n', strip=True)
        
        # Clean up whitespace
        lines = [line.strip() for line in text.split('\n') if line.strip()]
        return '\n'.join(lines)
    
    def _extract_title(self, soup: BeautifulSoup) -> str:
        """Extract page title"""
        if soup.title:
            return soup.title.string or ""
        h1 = soup.find('h1')
        if h1:
            return h1.get_text(strip=True)
        return ""
    
    def _detect_primitives(self, text: str) -> List[str]:
        """Detect CTF primitives in text using pattern matching"""
        text_lower = text.lower()
        detected = []
        
        for primitive, patterns in PRIMITIVE_PATTERNS.items():
            for pattern in patterns:
                if re.search(pattern, text_lower, re.IGNORECASE):
                    if primitive not in detected:
                        detected.append(primitive)
                    break
        
        return detected
    
    def _detect_category(self, text: str, primitives: List[str]) -> Optional[str]:
        """Detect CTF category based on content and primitives"""
        text_lower = text.lower()
        scores = {}
        
        for category, info in CTF_CATEGORIES.items():
            score = 0
            # Score based on primitive matches
            for prim in primitives:
                if prim in info.get("primitives", []):
                    score += 3
            # Score based on keyword matches
            for keyword in info.get("keywords", []):
                if keyword in text_lower:
                    score += 1
            # Score based on tool mentions
            for tool in info.get("tools", []):
                if tool in text_lower:
                    score += 2
            
            if score > 0:
                scores[category] = score
        
        if scores:
            return max(scores, key=scores.get)
        return None
    
    def _detect_tools(self, text: str) -> List[str]:
        """Detect security tools mentioned in text"""
        text_lower = text.lower()
        detected = []
        
        all_tools = set()
        for cat_info in CTF_CATEGORIES.values():
            all_tools.update(cat_info.get("tools", []))
        
        for tool in all_tools:
            if tool.lower() in text_lower:
                detected.append(tool)
        
        return detected
    
    def _extract_ctf_info(self, url: str, text: str) -> tuple:
        """Extract CTF name and year if present"""
        ctf_name = None
        ctf_year = None
        
        # Try to extract year
        year_match = re.search(r'20[12]\d', text[:1000])
        if year_match:
            ctf_year = int(year_match.group())
        
        # Try to extract CTF name from URL or title
        if 'ctftime.org' in url:
            # CTFTime writeup pattern
            ctf_match = re.search(r'CTF\s*[-:]?\s*([^|,\n]+)', text[:500], re.IGNORECASE)
            if ctf_match:
                ctf_name = ctf_match.group(1).strip()[:100]
        
        return ctf_name, ctf_year
    
    def crawl_page(self, url: str, depth: int = 0, rate_limit: float = None) -> Optional[CrawlResult]:
        """Crawl a single page"""
        url = self._normalize_url(url)
        
        # Skip if already visited
        if url in self.visited:
            return None
        
        self.visited.add(url)
        rate = rate_limit or self.default_rate_limit
        self._rate_limit(url, rate)
        
        try:
            response = self.session.get(url, timeout=30, allow_redirects=True)
            response.raise_for_status()
            
            # Skip non-HTML content
            content_type = response.headers.get('content-type', '')
            if 'text/html' not in content_type and 'application/xhtml' not in content_type:
                return None
            
            soup = BeautifulSoup(response.text, 'html.parser')
            
            title = self._extract_title(soup)
            content = self._extract_text(soup)
            
            # Skip if content too short or duplicate
            if len(content) < 100:
                return None
            
            content_hash = self._content_hash(content)
            if content_hash in self.visited_hashes:
                return None
            self.visited_hashes.add(content_hash)
            
            links = self._extract_links(soup, url)
            primitives = self._detect_primitives(content)
            category = self._detect_category(content, primitives)
            tools = self._detect_tools(content)
            ctf_name, ctf_year = self._extract_ctf_info(url, content)
            
            result = CrawlResult(
                url=url,
                title=title,
                content=content,
                links=links,
                category=category,
                primitives=primitives,
                tools=tools,
                ctf_name=ctf_name,
                ctf_year=ctf_year,
                depth=depth,
                success=True
            )
            
            logger.info(f"[depth={depth}] Crawled: {url} | category={category} | primitives={primitives[:3]}")
            return result
            
        except requests.RequestException as e:
            logger.warning(f"Failed to crawl {url}: {e}")
            return CrawlResult(
                url=url,
                title="",
                content="",
                depth=depth,
                success=False,
                error=str(e)
            )
    
    def deep_crawl(
        self,
        start_url: str,
        max_depth: int = 3,
        max_pages: int = 1000,
        rate_limit: float = None,
        url_filter: callable = None
    ) -> List[CrawlResult]:
        """
        Perform deep recursive crawl starting from URL
        
        Args:
            start_url: Starting URL
            max_depth: Maximum crawl depth
            max_pages: Maximum pages to crawl
            rate_limit: Seconds between requests
            url_filter: Optional function to filter URLs
        """
        results = []
        queue = deque([(start_url, 0)])  # (url, depth)
        
        while queue and len(results) < max_pages:
            url, depth = queue.popleft()
            
            if depth > max_depth:
                continue
            
            result = self.crawl_page(url, depth, rate_limit)
            
            if result and result.success:
                results.append(result)
                
                # Add child links to queue
                if depth < max_depth:
                    for link in result.links:
                        if link not in self.visited:
                            if url_filter is None or url_filter(link):
                                queue.append((link, depth + 1))
        
        logger.info(f"Deep crawl complete: {len(results)} pages from {start_url}")
        return results
    
    def crawl_source(self, source_name: str, max_pages: int = 500) -> List[CrawlResult]:
        """Crawl a predefined CTF source"""
        if source_name not in CTF_SOURCES:
            raise ValueError(f"Unknown source: {source_name}")
        
        config = CTF_SOURCES[source_name]
        start_url = config.get("writeups_url") or config.get("sitemap") or config["base_url"]
        
        # Create URL filter for this source
        base_domain = self._get_domain(config["base_url"])
        def url_filter(url: str) -> bool:
            return self._get_domain(url) == base_domain
        
        return self.deep_crawl(
            start_url=start_url,
            max_depth=config.get("max_depth", 3),
            max_pages=max_pages,
            rate_limit=config.get("rate_limit", 1.0),
            url_filter=url_filter
        )
    
    def crawl_all_sources(self, max_pages_per_source: int = 200) -> Dict[str, List[CrawlResult]]:
        """Crawl all configured CTF sources"""
        all_results = {}
        
        for source_name in CTF_SOURCES:
            logger.info(f"Starting crawl of {source_name}...")
            try:
                results = self.crawl_source(source_name, max_pages_per_source)
                all_results[source_name] = results
                logger.info(f"Completed {source_name}: {len(results)} pages")
            except Exception as e:
                logger.error(f"Failed to crawl {source_name}: {e}")
                all_results[source_name] = []
        
        return all_results


class CTFTimeSpider:
    """Specialized spider for CTFTime writeups"""
    
    def __init__(self, crawler: DeepCrawler):
        self.crawler = crawler
        self.base_url = "https://ctftime.org"
    
    def get_recent_writeups(self, pages: int = 10) -> List[str]:
        """Get URLs of recent writeups from CTFTime"""
        writeup_urls = []
        
        for page in range(1, pages + 1):
            url = f"{self.base_url}/writeups?page={page}"
            result = self.crawler.crawl_page(url, depth=0, rate_limit=2.0)
            
            if result and result.success:
                # Filter for writeup links
                for link in result.links:
                    if '/writeup/' in link:
                        writeup_urls.append(link)
            
            time.sleep(1)
        
        return list(set(writeup_urls))
    
    def crawl_writeups(self, max_writeups: int = 100) -> List[CrawlResult]:
        """Crawl CTFTime writeups"""
        writeup_urls = self.get_recent_writeups(pages=max_writeups // 10)
        results = []
        
        for url in writeup_urls[:max_writeups]:
            result = self.crawler.crawl_page(url, depth=1, rate_limit=1.5)
            if result and result.success:
                results.append(result)
        
        return results


class GitHubCrawler:
    """Specialized crawler for GitHub repos like PayloadsAllTheThings"""
    
    def __init__(self):
        self.session = requests.Session()
        self.session.headers.update({
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "VluggyBot/1.0"
        })
        # Add GitHub token if available
        token = os.environ.get("GITHUB_TOKEN")
        if token:
            self.session.headers["Authorization"] = f"token {token}"
    
    def get_repo_tree(self, owner: str, repo: str, branch: str = "master") -> List[Dict]:
        """Get file tree of a GitHub repo"""
        url = f"https://api.github.com/repos/{owner}/{repo}/git/trees/{branch}?recursive=1"
        response = self.session.get(url, timeout=30)
        response.raise_for_status()
        
        data = response.json()
        return [
            item for item in data.get("tree", [])
            if item["type"] == "blob" and item["path"].endswith(".md")
        ]
    
    def get_file_content(self, owner: str, repo: str, path: str, branch: str = "master") -> str:
        """Get raw content of a file"""
        url = f"https://raw.githubusercontent.com/{owner}/{repo}/{branch}/{path}"
        response = self.session.get(url, timeout=30)
        response.raise_for_status()
        return response.text
    
    def crawl_repo(self, owner: str, repo: str, branch: str = "master") -> List[CrawlResult]:
        """Crawl all markdown files in a repo"""
        results = []
        
        try:
            tree = self.get_repo_tree(owner, repo, branch)
            
            for item in tree:
                if not item["path"].endswith(".md"):
                    continue
                
                try:
                    content = self.get_file_content(owner, repo, item["path"], branch)
                    url = f"https://github.com/{owner}/{repo}/blob/{branch}/{item['path']}"
                    
                    # Parse markdown for primitives
                    crawler = DeepCrawler()
                    primitives = crawler._detect_primitives(content)
                    category = crawler._detect_category(content, primitives)
                    tools = crawler._detect_tools(content)
                    
                    result = CrawlResult(
                        url=url,
                        title=item["path"].split("/")[-1].replace(".md", ""),
                        content=content,
                        category=category,
                        primitives=primitives,
                        tools=tools,
                        depth=0,
                        success=True
                    )
                    results.append(result)
                    
                    time.sleep(0.3)  # Rate limit
                    
                except Exception as e:
                    logger.warning(f"Failed to get {item['path']}: {e}")
                    
        except Exception as e:
            logger.error(f"Failed to crawl repo {owner}/{repo}: {e}")
        
        return results


if __name__ == "__main__":
    # Test crawl
    crawler = DeepCrawler()
    
    # Test single source
    results = crawler.crawl_source("gtfobins", max_pages=20)
    
    for r in results[:5]:
        print(f"\n{'='*60}")
        print(f"URL: {r.url}")
        print(f"Title: {r.title}")
        print(f"Category: {r.category}")
        print(f"Primitives: {r.primitives}")
        print(f"Tools: {r.tools}")
        print(f"Content preview: {r.content[:200]}...")
