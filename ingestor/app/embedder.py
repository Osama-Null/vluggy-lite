"""
Embedding Pipeline for CTF Knowledge Base
Chunks content and generates vector embeddings
"""

import os
import json
import hashlib
import logging
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

import requests
from sentence_transformers import SentenceTransformer

from config import EMBEDDING_CONFIG, SUPABASE_SCHEMA
from crawler import CrawlResult

logging.basicConfig(level=logging.INFO)
logger = logging.getLogger(__name__)


@dataclass
class EmbeddedChunk:
    """A chunk of content with its embedding"""
    id: str
    source: str
    url: str
    title: str
    content: str
    category: Optional[str]
    primitives: List[str]
    tools: List[str]
    ctf_name: Optional[str]
    ctf_year: Optional[int]
    crawl_depth: int
    embedding: List[float]
    chunk_index: int
    total_chunks: int


class TextChunker:
    """
    Intelligent text chunking that preserves context
    """
    
    def __init__(
        self,
        chunk_size: int = 1500,
        chunk_overlap: int = 200,
        min_chunk_size: int = 100
    ):
        self.chunk_size = chunk_size
        self.chunk_overlap = chunk_overlap
        self.min_chunk_size = min_chunk_size
    
    def _split_by_headers(self, text: str) -> List[str]:
        """Split text by markdown headers"""
        import re
        # Split on markdown headers (# ## ### etc)
        parts = re.split(r'\n(?=#{1,4}\s)', text)
        return [p.strip() for p in parts if p.strip()]
    
    def _split_by_paragraphs(self, text: str) -> List[str]:
        """Split text by paragraphs"""
        parts = text.split('\n\n')
        return [p.strip() for p in parts if p.strip()]
    
    def chunk(self, text: str) -> List[str]:
        """
        Chunk text intelligently:
        1. Try to split by headers first
        2. If chunks too large, split by paragraphs
        3. If still too large, split by size with overlap
        """
        chunks = []
        
        # First pass: split by headers
        sections = self._split_by_headers(text)
        
        for section in sections:
            if len(section) <= self.chunk_size:
                if len(section) >= self.min_chunk_size:
                    chunks.append(section)
            else:
                # Section too large, split by paragraphs
                paragraphs = self._split_by_paragraphs(section)
                current_chunk = ""
                
                for para in paragraphs:
                    if len(current_chunk) + len(para) + 2 <= self.chunk_size:
                        current_chunk += ("\n\n" if current_chunk else "") + para
                    else:
                        if len(current_chunk) >= self.min_chunk_size:
                            chunks.append(current_chunk)
                        
                        # If paragraph itself is too large, force split
                        if len(para) > self.chunk_size:
                            for i in range(0, len(para), self.chunk_size - self.chunk_overlap):
                                sub_chunk = para[i:i + self.chunk_size]
                                if len(sub_chunk) >= self.min_chunk_size:
                                    chunks.append(sub_chunk)
                            current_chunk = ""
                        else:
                            current_chunk = para
                
                if len(current_chunk) >= self.min_chunk_size:
                    chunks.append(current_chunk)
        
        return chunks


class EmbeddingPipeline:
    """
    Generates embeddings and stores in Supabase
    """
    
    def __init__(self):
        self.model = SentenceTransformer(EMBEDDING_CONFIG["model"])
        self.chunker = TextChunker(
            chunk_size=EMBEDDING_CONFIG["chunk_size"],
            chunk_overlap=EMBEDDING_CONFIG["chunk_overlap"]
        )
        
        # Supabase config
        self.supabase_url = os.environ.get("SUPABASE_URL", "").rstrip("/")
        self.supabase_key = os.environ.get("SUPABASE_KEY", "")
        self.table = os.environ.get("SUPABASE_TABLE", "ctf_knowledge")
        
        if not self.supabase_url or not self.supabase_key:
            logger.warning("Supabase not configured. Embeddings will not be stored.")
    
    def _generate_id(self, url: str, chunk_index: int) -> str:
        """Generate unique ID for a chunk"""
        content = f"{url}_{chunk_index}"
        return hashlib.md5(content.encode()).hexdigest()[:16]
    
    def embed_text(self, text: str) -> List[float]:
        """Generate embedding for text"""
        embedding = self.model.encode(text)
        return embedding.tolist()
    
    def embed_texts(self, texts: List[str]) -> List[List[float]]:
        """Generate embeddings for multiple texts (batch)"""
        embeddings = self.model.encode(texts)
        return [e.tolist() for e in embeddings]
    
    def process_crawl_result(self, result: CrawlResult, source: str) -> List[EmbeddedChunk]:
        """Process a crawl result into embedded chunks"""
        chunks = self.chunker.chunk(result.content)
        
        if not chunks:
            return []
        
        # Batch embed all chunks
        embeddings = self.embed_texts(chunks)
        
        embedded_chunks = []
        for i, (chunk_text, embedding) in enumerate(zip(chunks, embeddings)):
            embedded_chunk = EmbeddedChunk(
                id=self._generate_id(result.url, i),
                source=source,
                url=result.url,
                title=result.title,
                content=chunk_text,
                category=result.category,
                primitives=result.primitives,
                tools=result.tools,
                ctf_name=result.ctf_name,
                ctf_year=result.ctf_year,
                crawl_depth=result.depth,
                embedding=embedding,
                chunk_index=i,
                total_chunks=len(chunks)
            )
            embedded_chunks.append(embedded_chunk)
        
        return embedded_chunks
    
    def store_chunk(self, chunk: EmbeddedChunk) -> bool:
        """Store a single chunk in Supabase"""
        if not self.supabase_url:
            return False
        
        row = {
            "id": chunk.id,
            "source": chunk.source,
            "url": chunk.url,
            "title": chunk.title,
            "content": chunk.content,
            "category": chunk.category,
            "primitives": chunk.primitives,
            "tools": chunk.tools,
            "ctf_name": chunk.ctf_name,
            "ctf_year": chunk.ctf_year,
            "crawl_depth": chunk.crawl_depth,
            "embedding": chunk.embedding,
        }
        
        try:
            response = requests.post(
                f"{self.supabase_url}/rest/v1/{self.table}",
                headers={
                    "apikey": self.supabase_key,
                    "Authorization": f"Bearer {self.supabase_key}",
                    "Content-Type": "application/json",
                    "Prefer": "resolution=merge-duplicates"
                },
                data=json.dumps(row),
                timeout=30
            )
            
            if response.status_code not in (200, 201):
                logger.error(f"Failed to store chunk {chunk.id}: {response.status_code} {response.text}")
                return False
            
            return True
            
        except requests.RequestException as e:
            logger.error(f"Request failed for chunk {chunk.id}: {e}")
            return False
    
    def store_chunks(self, chunks: List[EmbeddedChunk]) -> int:
        """Store multiple chunks, returns count of successful stores"""
        if not self.supabase_url:
            logger.warning("Supabase not configured, skipping storage")
            return 0
        
        success_count = 0
        for chunk in chunks:
            if self.store_chunk(chunk):
                success_count += 1
        
        return success_count
    
    def process_and_store(self, results: List[CrawlResult], source: str) -> Dict[str, int]:
        """Process crawl results and store embeddings"""
        stats = {
            "total_results": len(results),
            "total_chunks": 0,
            "stored": 0,
            "failed": 0
        }
        
        for result in results:
            if not result.success:
                continue
            
            chunks = self.process_crawl_result(result, source)
            stats["total_chunks"] += len(chunks)
            
            stored = self.store_chunks(chunks)
            stats["stored"] += stored
            stats["failed"] += len(chunks) - stored
        
        logger.info(f"Processed {source}: {stats}")
        return stats


class SemanticSearch:
    """
    Search the CTF knowledge base using semantic similarity
    """
    
    def __init__(self):
        self.model = SentenceTransformer(EMBEDDING_CONFIG["model"])
        self.supabase_url = os.environ.get("SUPABASE_URL", "").rstrip("/")
        self.supabase_key = os.environ.get("SUPABASE_KEY", "")
        self.table = os.environ.get("SUPABASE_TABLE", "ctf_knowledge")
    
    def search(
        self,
        query: str,
        category: Optional[str] = None,
        primitives: Optional[List[str]] = None,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Search knowledge base using semantic similarity
        
        Args:
            query: Natural language query
            category: Filter by category (web, pwn, crypto, etc.)
            primitives: Filter by primitives (sqli, rop, etc.)
            limit: Max results to return
        """
        if not self.supabase_url:
            logger.error("Supabase not configured")
            return []
        
        # Generate query embedding
        query_embedding = self.model.encode(query).tolist()
        
        # Build RPC call for vector similarity search
        # This assumes you have a Supabase function for similarity search
        rpc_data = {
            "query_embedding": query_embedding,
            "match_count": limit,
        }
        
        if category:
            rpc_data["filter_category"] = category
        
        try:
            # Use Supabase's pgvector similarity search
            response = requests.post(
                f"{self.supabase_url}/rest/v1/rpc/match_ctf_knowledge",
                headers={
                    "apikey": self.supabase_key,
                    "Authorization": f"Bearer {self.supabase_key}",
                    "Content-Type": "application/json"
                },
                data=json.dumps(rpc_data),
                timeout=30
            )
            
            if response.status_code == 200:
                return response.json()
            else:
                logger.error(f"Search failed: {response.status_code} {response.text}")
                return []
                
        except requests.RequestException as e:
            logger.error(f"Search request failed: {e}")
            return []
    
    def find_similar_challenges(
        self,
        description: str,
        category: Optional[str] = None,
        limit: int = 5
    ) -> List[Dict[str, Any]]:
        """
        Find similar CTF challenges/writeups based on description
        """
        # Enhance query with CTF-specific context
        enhanced_query = f"CTF challenge writeup: {description}"
        return self.search(enhanced_query, category=category, limit=limit)
    
    def get_exploit_patterns(
        self,
        primitive: str,
        limit: int = 10
    ) -> List[Dict[str, Any]]:
        """
        Get exploit patterns for a specific primitive
        """
        query = f"exploit technique for {primitive} vulnerability with code example"
        return self.search(query, primitives=[primitive], limit=limit)


if __name__ == "__main__":
    # Test chunking
    chunker = TextChunker()
    
    test_text = """
    # SQL Injection
    
    SQL injection is a code injection technique that exploits security vulnerabilities.
    
    ## Basic Techniques
    
    Use single quotes to break out of strings: ' OR '1'='1
    
    Union-based injection allows extracting data: UNION SELECT username, password FROM users
    
    ## Blind SQL Injection
    
    When no output is visible, use boolean-based or time-based techniques.
    
    Boolean: AND 1=1 vs AND 1=2
    Time: AND SLEEP(5)
    
    ## Tools
    
    - sqlmap: Automatic SQL injection tool
    - Burp Suite: Intercept and modify requests
    """
    
    chunks = chunker.chunk(test_text)
    print(f"Created {len(chunks)} chunks:")
    for i, chunk in enumerate(chunks):
        print(f"\n--- Chunk {i+1} ({len(chunk)} chars) ---")
        print(chunk[:200] + "..." if len(chunk) > 200 else chunk)
