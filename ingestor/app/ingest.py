"""
CTF Knowledge Base Ingestor
Deep crawls security resources and builds searchable knowledge base
"""

import os
import sys
import json
import time
import logging
import argparse
from typing import List, Dict, Optional

from crawler import DeepCrawler, CTFTimeSpider, GitHubCrawler, CrawlResult
from embedder import EmbeddingPipeline, SemanticSearch
from brain import CTFBrain
from config import CTF_SOURCES

logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(levelname)s - %(message)s',
    handlers=[
        logging.StreamHandler()
    ]
)

# Add file handler if logs directory exists
if os.path.exists('/opt/mcp-kali/logs'):
    logging.getLogger().addHandler(
        logging.FileHandler('/opt/mcp-kali/logs/ingestor.log')
    )

logger = logging.getLogger(__name__)


class CTFKnowledgeIngestor:
    """
    Main ingestor that orchestrates crawling, embedding, and storage
    """
    
    def __init__(self):
        self.crawler = DeepCrawler(max_workers=3)
        self.embedder = EmbeddingPipeline()
        self.brain = CTFBrain()
        
        # Stats
        self.stats = {
            "sources_crawled": 0,
            "pages_crawled": 0,
            "chunks_created": 0,
            "chunks_stored": 0,
            "errors": 0
        }
    
    def ingest_source(self, source_name: str, max_pages: int = 200) -> Dict:
        """Ingest a single CTF source"""
        logger.info(f"Starting ingestion of {source_name}...")
        
        try:
            # Crawl
            results = self.crawler.crawl_source(source_name, max_pages)
            self.stats["pages_crawled"] += len(results)
            
            # Embed and store
            embed_stats = self.embedder.process_and_store(results, source_name)
            self.stats["chunks_created"] += embed_stats["total_chunks"]
            self.stats["chunks_stored"] += embed_stats["stored"]
            
            self.stats["sources_crawled"] += 1
            
            logger.info(f"Completed {source_name}: {len(results)} pages, {embed_stats['stored']} chunks stored")
            return {"source": source_name, "pages": len(results), **embed_stats}
            
        except Exception as e:
            logger.error(f"Failed to ingest {source_name}: {e}")
            self.stats["errors"] += 1
            return {"source": source_name, "error": str(e)}
    
    def ingest_ctftime(self, max_writeups: int = 100) -> Dict:
        """Ingest CTFTime writeups"""
        logger.info(f"Ingesting CTFTime writeups (max {max_writeups})...")
        
        try:
            spider = CTFTimeSpider(self.crawler)
            results = spider.crawl_writeups(max_writeups)
            
            self.stats["pages_crawled"] += len(results)
            
            embed_stats = self.embedder.process_and_store(results, "ctftime")
            self.stats["chunks_created"] += embed_stats["total_chunks"]
            self.stats["chunks_stored"] += embed_stats["stored"]
            
            logger.info(f"Completed CTFTime: {len(results)} writeups, {embed_stats['stored']} chunks")
            return {"source": "ctftime", "writeups": len(results), **embed_stats}
            
        except Exception as e:
            logger.error(f"Failed to ingest CTFTime: {e}")
            self.stats["errors"] += 1
            return {"source": "ctftime", "error": str(e)}
    
    def ingest_github_repo(self, owner: str, repo: str, branch: str = "master") -> Dict:
        """Ingest a GitHub repository"""
        logger.info(f"Ingesting GitHub repo {owner}/{repo}...")
        
        try:
            gh_crawler = GitHubCrawler()
            results = gh_crawler.crawl_repo(owner, repo, branch)
            
            self.stats["pages_crawled"] += len(results)
            
            embed_stats = self.embedder.process_and_store(results, f"github:{owner}/{repo}")
            self.stats["chunks_created"] += embed_stats["total_chunks"]
            self.stats["chunks_stored"] += embed_stats["stored"]
            
            logger.info(f"Completed {owner}/{repo}: {len(results)} files, {embed_stats['stored']} chunks")
            return {"source": f"github:{owner}/{repo}", "files": len(results), **embed_stats}
            
        except Exception as e:
            logger.error(f"Failed to ingest {owner}/{repo}: {e}")
            self.stats["errors"] += 1
            return {"source": f"github:{owner}/{repo}", "error": str(e)}
    
    def ingest_all(self, max_pages_per_source: int = 100) -> Dict:
        """Ingest all configured sources"""
        logger.info("Starting full ingestion of all sources...")
        
        results = []
        
        # Ingest each configured source
        for source_name in CTF_SOURCES:
            result = self.ingest_source(source_name, max_pages_per_source)
            results.append(result)
            time.sleep(5)  # Pause between sources
        
        # Ingest CTFTime writeups
        result = self.ingest_ctftime(max_pages_per_source)
        results.append(result)
        
        # Ingest key GitHub repos
        github_repos = [
            ("swisskyrepo", "PayloadsAllTheThings", "master"),
            ("carlospolop", "hacktricks", "master"),
        ]
        
        for owner, repo, branch in github_repos:
            result = self.ingest_github_repo(owner, repo, branch)
            results.append(result)
            time.sleep(5)
        
        logger.info(f"Full ingestion complete: {self.stats}")
        return {
            "results": results,
            "stats": self.stats
        }
    
    def get_stats(self) -> Dict:
        """Get ingestion statistics"""
        return self.stats


def main():
    parser = argparse.ArgumentParser(description="CTF Knowledge Base Ingestor")
    parser.add_argument("--source", help="Ingest a specific source")
    parser.add_argument("--ctftime", action="store_true", help="Ingest CTFTime writeups")
    parser.add_argument("--github", help="Ingest GitHub repo (format: owner/repo)")
    parser.add_argument("--all", action="store_true", help="Ingest all sources")
    parser.add_argument("--max-pages", type=int, default=100, help="Max pages per source")
    parser.add_argument("--test", action="store_true", help="Run test analysis")
    
    args = parser.parse_args()
    
    # Check Supabase configuration
    if not os.environ.get("SUPABASE_URL") or not os.environ.get("SUPABASE_KEY"):
        logger.warning("Supabase not configured. Set SUPABASE_URL and SUPABASE_KEY env vars.")
        logger.warning("Running in test mode (no storage).")
    
    ingestor = CTFKnowledgeIngestor()
    
    if args.test:
        # Test the brain
        brain = CTFBrain()
        test_desc = """
        Found a web application with a login form. When entering ' in the 
        username field, we get: "You have an error in your SQL syntax"
        """
        analysis = brain.analyze_challenge(test_desc, url="http://test.com/login")
        print(json.dumps({
            "category": analysis.category,
            "confidence": analysis.confidence,
            "primitives": analysis.primitives,
            "tools": analysis.suggested_tools,
            "hints": analysis.hints[:5],
            "attack_vectors": analysis.attack_vectors[:3]
        }, indent=2))
        
    elif args.source:
        result = ingestor.ingest_source(args.source, args.max_pages)
        print(json.dumps(result, indent=2))
        
    elif args.ctftime:
        result = ingestor.ingest_ctftime(args.max_pages)
        print(json.dumps(result, indent=2))
        
    elif args.github:
        parts = args.github.split("/")
        if len(parts) != 2:
            print("GitHub repo must be in format: owner/repo")
            sys.exit(1)
        result = ingestor.ingest_github_repo(parts[0], parts[1])
        print(json.dumps(result, indent=2))
        
    elif args.all:
        result = ingestor.ingest_all(args.max_pages)
        print(json.dumps(result, indent=2))
        
    else:
        parser.print_help()


if __name__ == "__main__":
    main()
