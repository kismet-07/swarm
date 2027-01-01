CREATE TABLE public.articles (
    id BIGSERIAL PRIMARY KEY,
    title TEXT NOT NULL,
    body TEXT,
    category TEXT,
    published BOOLEAN NOT NULL DEFAULT TRUE,
    created_at TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

INSERT INTO public.articles (title, body, category) VALUES
('First article', 'Known PostgreSQL fixture value: SWARM_PG_ROW_ALPHA', 'training'),
('Second article', 'Known PostgreSQL fixture value: SWARM_PG_ROW_BETA', 'training'),
('Duplicate title', 'Duplicate-value fixture body', 'edge-cases'),
('Duplicate title', 'Duplicate-value fixture body', 'edge-cases'),
('Null body', NULL, 'edge-cases'),
('Empty body', '', 'edge-cases'),
('Large body', repeat('SWARM_PG_LARGE_FIELD_', 1200), 'edge-cases'),
('Unicode body', 'Cebu · 日本語 · Ελληνικά · العربية', 'edge-cases');

CREATE TABLE public.lab_accounts (
    id INTEGER PRIMARY KEY,
    username TEXT NOT NULL UNIQUE,
    display_name TEXT,
    balance NUMERIC(12,2) NOT NULL
);

INSERT INTO public.lab_accounts (id, username, display_name, balance) VALUES
(1, 'alice', 'Alice Example', 125.50),
(2, 'bob', NULL, 0.00),
(3, 'carol', '', 9999.99);

CREATE TABLE public.lab_binary (
    id INTEGER PRIMARY KEY,
    payload BYTEA NOT NULL
);

INSERT INTO public.lab_binary (id, payload) VALUES
(1, decode('0001027f80feff', 'hex')),
(2, decode('535741524d5f50475f42494e415259', 'hex'));

CREATE SCHEMA reporting;
CREATE TABLE reporting.monthly_summary (
    id INTEGER PRIMARY KEY,
    label TEXT NOT NULL,
    amount NUMERIC(10,2)
);
INSERT INTO reporting.monthly_summary VALUES
(1, 'January', 100.00),
(2, 'February', 200.00);
