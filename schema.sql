-- Лабораторная работа №1.
-- Предметная область: платформа экспериментов по обнаружению кибератак (ML).
-- Схема создаётся заново, поэтому ранее созданные объекты удаляются.

DROP SCHEMA IF EXISTS cyberlab CASCADE;

CREATE SCHEMA cyberlab;

-- Пользовательские перечисления (ENUM)
CREATE TYPE cyberlab.attack_type AS ENUM (
    'DDoS',
    'PHISHING',
    'RANSOMWARE',
    'MALWARE',
    'BENIGN'
);

CREATE TYPE cyberlab.run_status AS ENUM (
    'SUCCESS',
    'FAILED',
    'RUNNING'
);

-- Справочник ML-моделей
CREATE TABLE cyberlab.models (
    model_id    SERIAL PRIMARY KEY,
    name        TEXT NOT NULL UNIQUE CHECK (char_length(name) >= 2),
    framework   TEXT NOT NULL,
    is_active   BOOLEAN NOT NULL DEFAULT TRUE,
    created_at  TIMESTAMPTZ NOT NULL DEFAULT now()
);

-- Эксперименты: родительская таблица по отношению к запускам
CREATE TABLE cyberlab.experiments (
    experiment_id  SERIAL PRIMARY KEY,
    title          TEXT NOT NULL CHECK (char_length(title) >= 3),
    attack         cyberlab.attack_type NOT NULL,
    model_id       INTEGER REFERENCES cyberlab.models (model_id)
                       ON DELETE RESTRICT
                       ON UPDATE CASCADE,
    dataset_size   INTEGER NOT NULL CHECK (dataset_size > 0),
    f1_score       NUMERIC(5, 4) CHECK (f1_score BETWEEN 0 AND 1),
    started_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    tags           TEXT[] NOT NULL DEFAULT '{}',
    notes          TEXT
);

-- Запуски обучения: дочерняя таблица
CREATE TABLE cyberlab.runs (
    run_id         SERIAL PRIMARY KEY,
    experiment_id  INTEGER NOT NULL REFERENCES cyberlab.experiments (experiment_id)
                        ON DELETE CASCADE
                        ON UPDATE CASCADE,
    run_no         INTEGER NOT NULL CHECK (run_no > 0),
    status         cyberlab.run_status NOT NULL DEFAULT 'RUNNING',
    accuracy       NUMERIC(5, 4) NOT NULL CHECK (accuracy BETWEEN 0 AND 1),
    duration_sec   INTEGER CHECK (duration_sec > 0),
    feature_vector DOUBLE PRECISION[],
    created_at     TIMESTAMPTZ NOT NULL DEFAULT now(),
    UNIQUE (experiment_id, run_no)
);

CREATE INDEX idx_experiments_attack ON cyberlab.experiments (attack);
CREATE INDEX idx_experiments_started_at ON cyberlab.experiments (started_at);
