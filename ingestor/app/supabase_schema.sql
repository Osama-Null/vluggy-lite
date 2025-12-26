-- CTF Knowledge Base Schema for Supabase
-- Run this in your Supabase SQL editor

-- Enable pgvector extension for embeddings
CREATE EXTENSION IF NOT EXISTS vector;

-- Main knowledge table
CREATE TABLE IF NOT EXISTS ctf_knowledge (
    id TEXT PRIMARY KEY,
    source TEXT NOT NULL,
    url TEXT NOT NULL,
    title TEXT,
    content TEXT NOT NULL,
    category TEXT,  -- web, pwn, crypto, reversing, forensics, misc
    primitives TEXT[],  -- array of detected primitives
    tools TEXT[],  -- tools mentioned
    ctf_name TEXT,
    ctf_year INTEGER,
    crawl_depth INTEGER DEFAULT 0,
    embedding vector(384),  -- all-MiniLM-L6-v2 dimension
    created_at TIMESTAMPTZ DEFAULT NOW(),
    updated_at TIMESTAMPTZ DEFAULT NOW()
);

-- Indexes for fast filtering
CREATE INDEX IF NOT EXISTS idx_ctf_knowledge_category ON ctf_knowledge(category);
CREATE INDEX IF NOT EXISTS idx_ctf_knowledge_source ON ctf_knowledge(source);
CREATE INDEX IF NOT EXISTS idx_ctf_knowledge_primitives ON ctf_knowledge USING GIN(primitives);
CREATE INDEX IF NOT EXISTS idx_ctf_knowledge_tools ON ctf_knowledge USING GIN(tools);
CREATE INDEX IF NOT EXISTS idx_ctf_knowledge_ctf_year ON ctf_knowledge(ctf_year);

-- Vector similarity index (IVFFlat for speed, or HNSW for accuracy)
CREATE INDEX IF NOT EXISTS idx_ctf_knowledge_embedding ON ctf_knowledge 
USING ivfflat (embedding vector_cosine_ops) WITH (lists = 100);

-- Function for semantic search
CREATE OR REPLACE FUNCTION match_ctf_knowledge(
    query_embedding vector(384),
    match_count INT DEFAULT 10,
    filter_category TEXT DEFAULT NULL,
    filter_primitives TEXT[] DEFAULT NULL
)
RETURNS TABLE (
    id TEXT,
    source TEXT,
    url TEXT,
    title TEXT,
    content TEXT,
    category TEXT,
    primitives TEXT[],
    tools TEXT[],
    ctf_name TEXT,
    ctf_year INTEGER,
    similarity FLOAT
)
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN QUERY
    SELECT
        ck.id,
        ck.source,
        ck.url,
        ck.title,
        ck.content,
        ck.category,
        ck.primitives,
        ck.tools,
        ck.ctf_name,
        ck.ctf_year,
        1 - (ck.embedding <=> query_embedding) AS similarity
    FROM ctf_knowledge ck
    WHERE
        (filter_category IS NULL OR ck.category = filter_category)
        AND (filter_primitives IS NULL OR ck.primitives && filter_primitives)
    ORDER BY ck.embedding <=> query_embedding
    LIMIT match_count;
END;
$$;

-- Function to search by category and primitive
CREATE OR REPLACE FUNCTION search_by_primitive(
    primitive_name TEXT,
    match_count INT DEFAULT 20
)
RETURNS TABLE (
    id TEXT,
    url TEXT,
    title TEXT,
    content TEXT,
    category TEXT,
    primitives TEXT[],
    tools TEXT[]
)
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN QUERY
    SELECT
        ck.id,
        ck.url,
        ck.title,
        ck.content,
        ck.category,
        ck.primitives,
        ck.tools
    FROM ctf_knowledge ck
    WHERE primitive_name = ANY(ck.primitives)
    ORDER BY ck.created_at DESC
    LIMIT match_count;
END;
$$;

-- Function to get stats
CREATE OR REPLACE FUNCTION get_knowledge_stats()
RETURNS TABLE (
    total_docs BIGINT,
    by_category JSON,
    by_source JSON,
    top_primitives JSON
)
LANGUAGE plpgsql
AS $$
BEGIN
    RETURN QUERY
    SELECT
        COUNT(*)::BIGINT,
        (SELECT json_object_agg(category, cnt) FROM (
            SELECT category, COUNT(*) as cnt FROM ctf_knowledge GROUP BY category
        ) t),
        (SELECT json_object_agg(source, cnt) FROM (
            SELECT source, COUNT(*) as cnt FROM ctf_knowledge GROUP BY source
        ) t),
        (SELECT json_agg(json_build_object('primitive', prim, 'count', cnt)) FROM (
            SELECT unnest(primitives) as prim, COUNT(*) as cnt 
            FROM ctf_knowledge 
            GROUP BY prim 
            ORDER BY cnt DESC 
            LIMIT 20
        ) t);
END;
$$;

-- Row Level Security (optional, enable if using Supabase Auth)
-- ALTER TABLE ctf_knowledge ENABLE ROW LEVEL SECURITY;
-- CREATE POLICY "Allow public read" ON ctf_knowledge FOR SELECT USING (true);

-- Trigger to update updated_at
CREATE OR REPLACE FUNCTION update_updated_at()
RETURNS TRIGGER AS $$
BEGIN
    NEW.updated_at = NOW();
    RETURN NEW;
END;
$$ LANGUAGE plpgsql;

CREATE TRIGGER trigger_update_timestamp
BEFORE UPDATE ON ctf_knowledge
FOR EACH ROW
EXECUTE FUNCTION update_updated_at();

-- Grant permissions for the anon role (Supabase)
GRANT SELECT ON ctf_knowledge TO anon;
GRANT EXECUTE ON FUNCTION match_ctf_knowledge TO anon;
GRANT EXECUTE ON FUNCTION search_by_primitive TO anon;
GRANT EXECUTE ON FUNCTION get_knowledge_stats TO anon;
