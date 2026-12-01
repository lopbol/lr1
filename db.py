"""Слой работы с PostgreSQL: подключение, DDL/DML, транзакции, ошибки, лог."""

from __future__ import annotations

import logging
import sys
from contextlib import contextmanager
from datetime import date, datetime
from pathlib import Path
from typing import Any

import psycopg2
from psycopg2 import errorcodes, errors

from config import DB_CONFIG

BASE_DIR = Path(__file__).resolve().parent
SCHEMA_FILE = BASE_DIR / "schema.sql"
LOG_FILE = BASE_DIR / "app.log"

ATTACK_TYPES = ("DDoS", "PHISHING", "RANSOMWARE", "MALWARE", "BENIGN")
RUN_STATUSES = ("SUCCESS", "FAILED", "RUNNING")
FRAMEWORKS = ("PyTorch", "TensorFlow", "scikit-learn", "ONNX Runtime")

logger = logging.getLogger("cyberlab")


class SchemaMissingError(Exception):
    """Схема ещё не создана."""


class ForeignKeyDemoError(Exception):
    """Ожидаемое нарушение внешнего ключа в демонстрации."""


def setup_logging() -> None:
    """Файловый лог с временными метками (INFO/ERROR) + вывод в консоль."""
    if logger.handlers:
        return
    logger.setLevel(logging.INFO)
    logger.propagate = False
    formatter = logging.Formatter(
        "%(asctime)s [%(levelname)s] %(message)s", datefmt="%Y-%m-%d %H:%M:%S"
    )
    file_handler = logging.FileHandler(LOG_FILE, encoding="utf-8")
    file_handler.setFormatter(formatter)
    logger.addHandler(file_handler)
    if sys.stderr is not None:
        console_handler = logging.StreamHandler()
        console_handler.setFormatter(formatter)
        logger.addHandler(console_handler)


def _technical_info(exc: BaseException) -> str:
    parts: list[str] = []
    pgcode = getattr(exc, "pgcode", None)
    if pgcode:
        parts.append(f"SQLSTATE {pgcode}")
    diag = getattr(exc, "diag", None)
    if diag is not None:
        if diag.constraint_name:
            parts.append(f"ограничение {diag.constraint_name}")
        if diag.column_name:
            parts.append(f"поле {diag.column_name}")
    return "; ".join(parts)


def _with_technical(message: str, exc: BaseException) -> str:
    tech = _technical_info(exc)
    return f"{message}\n\nТехническая информация: {tech}." if tech else message


def format_db_error(exc: BaseException) -> str:
    """Преобразует ошибку PostgreSQL в понятное пользователю сообщение."""
    if not isinstance(exc, psycopg2.Error):
        return f"Непредвиденная ошибка: {exc}"

    pgcode = exc.pgcode
    diag = exc.diag
    constraint = diag.constraint_name if diag is not None else None
    column = diag.column_name if diag is not None else None

    if pgcode == errorcodes.INVALID_PASSWORD:
        return _with_technical(
            "Неверный пароль пользователя PostgreSQL. "
            "Проверьте параметры в файле config.py.",
            exc,
        )

    if pgcode in (errorcodes.INVALID_CATALOG_NAME,):
        return _with_technical(
            "База данных не найдена. Создайте её (например, cyberlab) "
            "или укажите другое имя в config.py.",
            exc,
        )

    if pgcode == errorcodes.UNDEFINED_TABLE:
        return _with_technical(
            "Таблица не найдена. Сначала нажмите «Создать схему и таблицы».",
            exc,
        )

    if pgcode in (errorcodes.UNDEFINED_OBJECT,):
        return _with_technical(
            "Не найден пользовательский тип или другой объект схемы. "
            "Сначала нажмите «Создать схему и таблицы».",
            exc,
        )

    if isinstance(exc, psycopg2.OperationalError):
        first_line = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
        return (
            "Не удалось подключиться к PostgreSQL.\n"
            "Проверьте, что сервер запущен, база данных существует, "
            "а host/port/user/password в config.py указаны верно."
            + (f"\n\nТехническая информация: {first_line}" if first_line else "")
        )

    if pgcode == errorcodes.UNIQUE_VIOLATION:
        messages = {
            "models_name_key": "Модель с таким названием уже есть в справочнике.",
            "runs_experiment_id_run_no_key": "У этого эксперимента уже есть запуск с таким номером.",
        }
        return _with_technical(
            messages.get(
                constraint,
                "Нарушено ограничение UNIQUE: такая запись уже существует.",
            ),
            exc,
        )

    if pgcode == errorcodes.NOT_NULL_VIOLATION:
        field = f" «{column}»" if column else ""
        return _with_technical(
            f"Не заполнено обязательное поле{field} (ограничение NOT NULL).",
            exc,
        )

    if pgcode == errorcodes.CHECK_VIOLATION:
        messages = {
            "models_name_check": "Имя модели должно содержать минимум 2 символа.",
            "experiments_title_check": "Название эксперимента должно содержать минимум 3 символа.",
            "experiments_dataset_size_check": "Размер датасета должен быть больше 0.",
            "experiments_f1_score_check": "F1-мера должна находиться в диапазоне от 0 до 1.",
            "runs_accuracy_check": "Accuracy должна находиться в диапазоне от 0 до 1.",
            "runs_duration_sec_check": "Длительность запуска должна быть больше 0.",
            "runs_run_no_check": "Номер запуска должен быть больше 0.",
        }
        return _with_technical(
            messages.get(
                constraint,
                "Значение не прошло проверку ограничения CHECK.",
            ),
            exc,
        )

    if pgcode == errorcodes.RESTRICT_VIOLATION:
        return _with_technical(
            "Нельзя удалить запись: на неё ссылаются связанные записи "
            "(ON DELETE RESTRICT).",
            exc,
        )

    if pgcode == errorcodes.FOREIGN_KEY_VIOLATION:
        messages = {
            "runs_experiment_id_fkey": (
                "Указанного эксперимента не существует. "
                "Сначала добавьте эксперимент, затем запуск."
            ),
            "experiments_model_id_fkey": "Указанной модели не существует.",
        }
        return _with_technical(
            messages.get(
                constraint,
                "Нарушена ссылочная целостность: связанная запись не найдена "
                "или ещё используется.",
            ),
            exc,
        )

    if pgcode in (
        errorcodes.INVALID_TEXT_REPRESENTATION,
        errorcodes.DATATYPE_MISMATCH,
        errorcodes.INVALID_DATETIME_FORMAT,
    ):
        return _with_technical(
            "Значение не соответствует типу данных PostgreSQL. "
            "Проверьте формат введённых данных.",
            exc,
        )

    if pgcode in (
        errorcodes.STRING_DATA_RIGHT_TRUNCATION,
        errorcodes.NUMERIC_VALUE_OUT_OF_RANGE,
    ):
        return _with_technical(
            "Значение выходит за допустимые пределы для этого поля.",
            exc,
        )

    if pgcode == errorcodes.INSUFFICIENT_PRIVILEGE:
        return _with_technical(
            "Недостаточно прав у пользователя PostgreSQL для этой операции.",
            exc,
        )

    first_line = str(exc).strip().splitlines()[0] if str(exc).strip() else ""
    return _with_technical(
        f"Ошибка PostgreSQL: {first_line}" if first_line else "Ошибка PostgreSQL.",
        exc,
    )


class Database:
    """Все операции открывают отдельное соединение и выполняются в транзакции."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        self.config = dict(config or DB_CONFIG)

    def _target(self) -> str:
        return (
            f"{self.config['host']}:{self.config['port']}/"
            f"{self.config['dbname']} (пользователь {self.config['user']})"
        )

    @contextmanager
    def _connection(self, action: str):
        logger.info("Подключение к PostgreSQL %s — %s", self._target(), action)
        try:
            conn = psycopg2.connect(**self.config)
        except psycopg2.Error as exc:
            logger.error(
                "Ошибка подключения к %s: %s", self._target(), format_db_error(exc)
            )
            raise
        try:
            yield conn
            conn.commit()
        except Exception:
            conn.rollback()
            logger.error("Транзакция откатана (ROLLBACK) — %s", action)
            raise
        finally:
            conn.close()

    # ------------------------------------------------------------------ DDL
    def create_schema(self) -> None:
        """Выполняет schema.sql: DROP/CREATE схемы, типов, таблиц, индексов."""
        if not SCHEMA_FILE.exists():
            raise FileNotFoundError(f"Не найден файл {SCHEMA_FILE}")
        sql = SCHEMA_FILE.read_text(encoding="utf-8")
        logger.info(
            "DDL: выполнение schema.sql (DROP SCHEMA IF EXISTS cyberlab CASCADE; "
            "CREATE SCHEMA/TYPE/TABLE/INDEX)"
        )
        try:
            with self._connection("создание схемы") as conn:
                with conn.cursor() as cur:
                    cur.execute(sql)
        except psycopg2.Error as exc:
            logger.error("Ошибка DDL при создании схемы: %s", format_db_error(exc))
            raise
        logger.info("DDL: схема cyberlab успешно создана")

    # ----------------------------------------------------------------- DML
    def insert_model(self, name: str, framework: str, is_active: bool) -> int:
        sql = (
            "INSERT INTO cyberlab.models (name, framework, is_active) "
            "VALUES (%s, %s, %s) RETURNING model_id"
        )
        logger.info("DML: INSERT INTO cyberlab.models (name, framework, is_active)")
        try:
            with self._connection("вставка модели") as conn:
                with conn.cursor() as cur:
                    cur.execute(sql, (name, framework, is_active))
                    model_id = cur.fetchone()[0]
        except psycopg2.Error as exc:
            logger.error("Ошибка вставки модели: %s", format_db_error(exc))
            raise
        logger.info("DML: добавлена модель model_id=%s, name=%r", model_id, name)
        return model_id

    def insert_experiment(
        self,
        title: str,
        attack: str,
        model_id: int | None,
        dataset_size: int,
        f1_score: float,
        started_at: datetime,
        tags: list[str],
        notes: str | None,
    ) -> int:
        sql = """
            INSERT INTO cyberlab.experiments
                (title, attack, model_id, dataset_size, f1_score,
                 started_at, tags, notes)
            VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
            RETURNING experiment_id
        """
        logger.info(
            "DML: INSERT INTO cyberlab.experiments (title, attack, model_id, "
            "dataset_size, f1_score, started_at, tags, notes)"
        )
        try:
            with self._connection("вставка эксперимента") as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        sql,
                        (
                            title,
                            attack,
                            model_id,
                            dataset_size,
                            f1_score,
                            started_at,
                            tags,
                            notes,
                        ),
                    )
                    experiment_id = cur.fetchone()[0]
        except psycopg2.Error as exc:
            logger.error("Ошибка вставки эксперимента: %s", format_db_error(exc))
            raise
        logger.info(
            "DML: добавлен эксперимент experiment_id=%s, title=%r, attack=%s",
            experiment_id,
            title,
            attack,
        )
        return experiment_id

    def insert_run(
        self,
        experiment_id: int,
        run_no: int,
        status: str,
        accuracy: float,
        duration_sec: int,
        feature_vector: list[float] | None,
    ) -> int:
        sql = """
            INSERT INTO cyberlab.runs
                (experiment_id, run_no, status, accuracy, duration_sec, feature_vector)
            VALUES (%s, %s, %s, %s, %s, %s)
            RETURNING run_id
        """
        logger.info(
            "DML: INSERT INTO cyberlab.runs (experiment_id, run_no, status, "
            "accuracy, duration_sec, feature_vector)"
        )
        try:
            with self._connection("вставка запуска") as conn:
                with conn.cursor() as cur:
                    cur.execute(
                        sql,
                        (
                            experiment_id,
                            run_no,
                            status,
                            accuracy,
                            duration_sec,
                            feature_vector,
                        ),
                    )
                    run_id = cur.fetchone()[0]
        except psycopg2.Error as exc:
            logger.error("Ошибка вставки запуска: %s", format_db_error(exc))
            raise
        logger.info(
            "DML: добавлен запуск run_id=%s (experiment_id=%s, run_no=%s)",
            run_id,
            experiment_id,
            run_no,
        )
        return run_id

    # ---------------------------------------------------------------- SELECT
    def list_models(self) -> list[tuple[int, str]]:
        sql = "SELECT model_id, name FROM cyberlab.models ORDER BY name"
        try:
            with self._connection("чтение списка моделей") as conn:
                with conn.cursor() as cur:
                    cur.execute(sql)
                    rows = cur.fetchall()
        except psycopg2.Error as exc:
            logger.error("Ошибка чтения моделей: %s", format_db_error(exc))
            raise
        return rows

    def list_experiments(self) -> list[tuple[int, str, str]]:
        sql = (
            "SELECT experiment_id, title, attack::text "
            "FROM cyberlab.experiments ORDER BY experiment_id"
        )
        try:
            with self._connection("чтение списка экспериментов") as conn:
                with conn.cursor() as cur:
                    cur.execute(sql)
                    rows = cur.fetchall()
        except psycopg2.Error as exc:
            logger.error("Ошибка чтения экспериментов: %s", format_db_error(exc))
            raise
        return rows

    def fetch_summary(
        self,
        attack: str | None = None,
        date_from: date | None = None,
        min_f1: float | None = None,
    ) -> list[tuple]:
        """Сводная таблица экспериментов с JOIN моделей и запусков."""
        conditions: list[str] = []
        params: list[Any] = []
        if attack:
            conditions.append("e.attack = %s::cyberlab.attack_type")
            params.append(attack)
        if date_from is not None:
            conditions.append("e.started_at >= %s")
            params.append(date_from)
        if min_f1 is not None:
            conditions.append("e.f1_score >= %s")
            params.append(min_f1)
        where = ("WHERE " + " AND ".join(conditions)) if conditions else ""

        sql = f"""
            SELECT
                e.experiment_id,
                e.title,
                e.attack::text,
                COALESCE(m.name, '—'),
                e.started_at,
                e.dataset_size,
                e.f1_score,
                array_to_string(e.tags, ', '),
                COUNT(r.run_id),
                MAX(r.accuracy)
            FROM cyberlab.experiments e
            LEFT JOIN cyberlab.models m ON m.model_id = e.model_id
            LEFT JOIN cyberlab.runs r ON r.experiment_id = e.experiment_id
            {where}
            GROUP BY e.experiment_id, m.name
            ORDER BY e.experiment_id
        """
        logger.info(
            "SELECT: сводка экспериментов (attack=%r, date_from=%r, min_f1=%r)",
            attack,
            date_from,
            min_f1,
        )
        try:
            with self._connection("чтение сводной таблицы") as conn:
                with conn.cursor() as cur:
                    cur.execute(sql, params)
                    rows = cur.fetchall()
        except psycopg2.Error as exc:
            logger.error("Ошибка чтения сводной таблицы: %s", format_db_error(exc))
            raise
        return rows

    # ------------------------------------------------------- Демонстрация FK
    def demonstrate_fk_violation(self) -> str:
        """Пытается вставить запуск со ссылкой на несуществующий эксперимент.

        СУБД обязана отклонить вставку, после чего выполняется ROLLBACK.
        Возвращает понятное описание ошибки.
        """
        sql = (
            "INSERT INTO cyberlab.runs (experiment_id, run_no, accuracy) "
            "VALUES (999999, 1, 0.5)"
        )
        logger.info(
            "FK-демонстрация: попытка вставить запуск с experiment_id=999999"
        )
        try:
            with self._connection("демонстрация FOREIGN KEY") as conn:
                with conn.cursor() as cur:
                    cur.execute("SELECT to_regclass('cyberlab.runs')")
                    if cur.fetchone()[0] is None:
                        raise SchemaMissingError(
                            "Схема cyberlab ещё не создана. "
                            "Сначала нажмите «Создать схему и таблицы»."
                        )
                    try:
                        cur.execute(sql)
                    except errors.ForeignKeyViolation as exc:
                        message = format_db_error(exc)
                        logger.warning(
                            "FK-демонстрация: СУБД отклонила вставку — %s", message
                        )
                        raise ForeignKeyDemoError(message) from exc
                    raise RuntimeError(
                        "СУБД неожиданно разрешила вставить запись "
                        "с несуществующим experiment_id."
                    )
        except ForeignKeyDemoError as exc:
            return str(exc)
