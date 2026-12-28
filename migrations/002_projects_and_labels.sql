ALTER TABLE shares ADD COLUMN IF NOT EXISTS project text;
UPDATE shares SET project = slug WHERE project IS NULL;

ALTER TABLE comments ADD COLUMN IF NOT EXISTS label text;
