"""Лабораторная работа №1: настольное приложение для работы с PostgreSQL."""

from __future__ import annotations

import sys

import psycopg2
from PySide6.QtCore import QDate, QDateTime, Qt
from PySide6.QtWidgets import (
    QApplication,
    QCheckBox,
    QComboBox,
    QDateEdit,
    QDateTimeEdit,
    QDialog,
    QDoubleSpinBox,
    QFormLayout,
    QGroupBox,
    QHBoxLayout,
    QHeaderView,
    QLabel,
    QLineEdit,
    QMainWindow,
    QMessageBox,
    QPushButton,
    QSpinBox,
    QTableWidget,
    QTableWidgetItem,
    QTabWidget,
    QVBoxLayout,
    QWidget,
)

from config import DB_CONFIG
from db import (
    ATTACK_TYPES,
    FRAMEWORKS,
    LOG_FILE,
    RUN_STATUSES,
    Database,
    SchemaMissingError,
    format_db_error,
    logger,
    setup_logging,
)


def parse_list(text: str) -> list[str]:
    return [part.strip() for part in text.split(",") if part.strip()]


def parse_vector(text: str) -> list[float] | None:
    if not text.strip():
        return None
    try:
        return [float(part) for part in text.replace(";", ",").split(",") if part.strip()]
    except ValueError as exc:
        raise ValueError(
            "Вектор признаков должен состоять из чисел, разделённых запятыми. "
            "Пример: 0.15, 0.72, 0.03"
        ) from exc


class MainWindow(QMainWindow):
    def __init__(self) -> None:
        super().__init__()
        self.db = Database()
        self.setWindowTitle("Лабораторная работа №1 — PostgreSQL")
        self.setMinimumSize(580, 390)
        self.resize(580, 390)
        self._build_ui()

    def _build_ui(self) -> None:
        central = QWidget()
        layout = QVBoxLayout(central)
        layout.setContentsMargins(24, 20, 24, 16)
        layout.setSpacing(10)

        title = QLabel("Эксперименты по обнаружению кибератак")
        title.setStyleSheet("font-size: 18px; font-weight: 600;")
        subtitle = QLabel(
            "Лабораторная работа №1 · PostgreSQL + PySide6\n"
            "Схема cyberlab: модели, эксперименты и запуски обучения."
        )
        subtitle.setWordWrap(True)
        subtitle.setStyleSheet("color: #555;")
        layout.addWidget(title)
        layout.addWidget(subtitle)
        layout.addSpacing(6)

        self.create_button = QPushButton("Создать схему и таблицы")
        self.insert_button = QPushButton("Внести данные")
        self.view_button = QPushButton("Показать данные")
        self.fk_button = QPushButton("Проверить ссылочную целостность (FK)")
        for button in (
            self.create_button,
            self.insert_button,
            self.view_button,
            self.fk_button,
        ):
            button.setMinimumHeight(36)
            layout.addWidget(button)

        self.create_button.setToolTip(
            "Выполняет schema.sql: заново создаёт схему cyberlab, типы ENUM и таблицы"
        )
        self.insert_button.setToolTip("Открывает модальное окно добавления данных")
        self.view_button.setToolTip("Открывает окно сводной таблицы с фильтрами")
        self.fk_button.setToolTip(
            "Показывает, что СУБД не позволяет вставить запись с несуществующей ссылкой"
        )

        layout.addStretch()

        info = QLabel(
            f"БД: {DB_CONFIG['host']}:{DB_CONFIG['port']}/{DB_CONFIG['dbname']}   ·   "
            f"Лог: {LOG_FILE.name}"
        )
        info.setStyleSheet("color: #777; font-size: 11px;")
        layout.addWidget(info)
        self.setCentralWidget(central)
        self.statusBar().showMessage("Готово")

        self.create_button.clicked.connect(self._create_schema)
        self.insert_button.clicked.connect(self._open_insert)
        self.view_button.clicked.connect(self._open_view)
        self.fk_button.clicked.connect(self._check_fk)

    def _create_schema(self) -> None:
        answer = QMessageBox.question(
            self,
            "Создать схему",
            "Схема cyberlab будет создана заново.\n"
            "Все существующие таблицы этой схемы и их данные будут удалены.\n\n"
            "Продолжить?",
            QMessageBox.Yes | QMessageBox.No,
            QMessageBox.No,
        )
        if answer != QMessageBox.Yes:
            return
        self.statusBar().showMessage("Создание схемы...")
        try:
            self.db.create_schema()
        except psycopg2.Error as exc:
            self.statusBar().showMessage("Ошибка")
            QMessageBox.critical(self, "Ошибка БД", format_db_error(exc))
            return
        except Exception as exc:  # noqa: BLE001
            logger.exception("Не удалось создать схему")
            self.statusBar().showMessage("Ошибка")
            QMessageBox.critical(self, "Ошибка", f"Не удалось создать схему:\n{exc}")
            return
        self.statusBar().showMessage("Схема создана")
        QMessageBox.information(
            self,
            "Готово",
            "Схема cyberlab создана:\n"
            "• типы attack_type и run_status;\n"
            "• таблицы models, experiments, runs;\n"
            "• ограничения NOT NULL, UNIQUE, CHECK, PRIMARY KEY, FOREIGN KEY.",
        )

    def _open_insert(self) -> None:
        try:
            dialog = InsertDialog(self.db, self)
        except psycopg2.Error as exc:
            QMessageBox.critical(self, "Ошибка БД", format_db_error(exc))
            return
        except SchemaMissingError as exc:
            QMessageBox.warning(self, "Схема не создана", str(exc))
            return
        logger.info("Открыто окно «Добавить данные»")
        dialog.exec()
        self.statusBar().showMessage("Готово")

    def _open_view(self) -> None:
        dialog = ViewDialog(self.db, self)
        if dialog.load_failed:
            self.statusBar().showMessage("Ошибка")
            return
        logger.info("Открыто окно «Показать данные»")
        dialog.exec()
        self.statusBar().showMessage("Готово")

    def _check_fk(self) -> None:
        self.statusBar().showMessage("Проверка внешнего ключа...")
        try:
            message = self.db.demonstrate_fk_violation()
        except SchemaMissingError as exc:
            self.statusBar().showMessage("Схема не создана")
            QMessageBox.warning(self, "Схема не создана", str(exc))
            return
        except psycopg2.Error as exc:
            self.statusBar().showMessage("Ошибка")
            QMessageBox.critical(self, "Ошибка БД", format_db_error(exc))
            return
        except Exception as exc:  # noqa: BLE001
            logger.exception("Ошибка демонстрации FK")
            self.statusBar().showMessage("Ошибка")
            QMessageBox.critical(self, "Ошибка", str(exc))
            return
        self.statusBar().showMessage("Проверка выполнена")
        QMessageBox.information(
            self,
            "Ссылочная целостность работает",
            "Попытка вставить запуск со ссылкой на несуществующий эксперимент "
            "(experiment_id = 999999) отклонена СУБД.\n\n"
            f"{message}\n\n"
            "Транзакция автоматически откатана (ROLLBACK). "
            "Нарушить связи между таблицами через приложение нельзя.",
        )


class InsertDialog(QDialog):
    """Модальное окно с тремя формами: модель, эксперимент, запуск."""

    def __init__(self, db: Database, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db = db
        self.setWindowTitle("Добавить данные")
        self.setMinimumWidth(520)
        self.setModal(True)

        layout = QVBoxLayout(self)
        self.tabs = QTabWidget()
        self.tabs.addTab(self._build_model_tab(), "Модель")
        self.tabs.addTab(self._build_experiment_tab(), "Эксперимент")
        self.tabs.addTab(self._build_run_tab(), "Запуск")
        layout.addWidget(self.tabs)

        buttons = QHBoxLayout()
        buttons.addStretch()
        self.submit_button = QPushButton("Добавить")
        self.submit_button.setDefault(True)
        self.close_button = QPushButton("Закрыть")
        buttons.addWidget(self.submit_button)
        buttons.addWidget(self.close_button)
        layout.addLayout(buttons)

        self.submit_button.clicked.connect(self._submit)
        self.close_button.clicked.connect(self.reject)
        self.tabs.currentChanged.connect(self._update_submit_text)
        self._update_submit_text()
        self._load_choices()

    # ------------------------------------------------------------- вкладки
    def _build_model_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        form.setContentsMargins(16, 16, 16, 16)
        form.setSpacing(10)

        self.model_name = QLineEdit()
        self.model_name.setPlaceholderText("Например, CNN-DDoS-Detector")
        self.model_framework = QComboBox()
        self.model_framework.addItems(FRAMEWORKS)
        self.model_active = QCheckBox("Модель активна")
        self.model_active.setChecked(True)

        form.addRow("Название модели *", self.model_name)
        form.addRow("Фреймворк *", self.model_framework)
        form.addRow("", self.model_active)
        hint = QLabel(
            "Название уникально (UNIQUE) и должно содержать минимум 2 символа (CHECK)."
        )
        hint.setWordWrap(True)
        hint.setStyleSheet("color: #777;")
        form.addRow(hint)
        return tab

    def _build_experiment_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        form.setContentsMargins(16, 16, 16, 16)
        form.setSpacing(8)

        self.exp_title = QLineEdit()
        self.exp_title.setPlaceholderText("Например, Детекция DDoS на CICIDS2017")
        self.exp_attack = QComboBox()
        self.exp_attack.addItems(ATTACK_TYPES)
        self.exp_model = QComboBox()
        self.exp_dataset = QSpinBox()
        self.exp_dataset.setRange(1, 100_000_000)
        self.exp_dataset.setValue(50_000)
        self.exp_dataset.setGroupSeparatorShown(True)
        self.exp_f1 = QDoubleSpinBox()
        self.exp_f1.setRange(0.0, 1.0)
        self.exp_f1.setDecimals(4)
        self.exp_f1.setSingleStep(0.01)
        self.exp_f1.setValue(0.90)
        self.exp_started = QDateTimeEdit(QDateTime.currentDateTime())
        self.exp_started.setCalendarPopup(True)
        self.exp_started.setDisplayFormat("dd.MM.yyyy HH:mm")
        self.exp_tags = QLineEdit()
        self.exp_tags.setPlaceholderText("DDoS, baseline, CICIDS2017")
        self.exp_notes = QLineEdit()
        self.exp_notes.setPlaceholderText("Необязательный комментарий")

        form.addRow("Название *", self.exp_title)
        form.addRow("Тип атаки * (ENUM)", self.exp_attack)
        form.addRow("Модель", self.exp_model)
        form.addRow("Размер датасета *", self.exp_dataset)
        form.addRow("F1-мера (0…1) *", self.exp_f1)
        form.addRow("Дата начала *", self.exp_started)
        form.addRow("Теги (TEXT[])", self.exp_tags)
        form.addRow("Заметка", self.exp_notes)
        return tab

    def _build_run_tab(self) -> QWidget:
        tab = QWidget()
        form = QFormLayout(tab)
        form.setContentsMargins(16, 16, 16, 16)
        form.setSpacing(8)

        self.run_experiment = QComboBox()
        self.run_no = QSpinBox()
        self.run_no.setRange(1, 100_000)
        self.run_status = QComboBox()
        self.run_status.addItems(RUN_STATUSES)
        self.run_accuracy = QDoubleSpinBox()
        self.run_accuracy.setRange(0.0, 1.0)
        self.run_accuracy.setDecimals(4)
        self.run_accuracy.setSingleStep(0.01)
        self.run_accuracy.setValue(0.90)
        self.run_duration = QSpinBox()
        self.run_duration.setRange(1, 86_400)
        self.run_duration.setValue(300)
        self.run_duration.setSuffix(" сек")
        self.run_vector = QLineEdit()
        self.run_vector.setPlaceholderText("0.15, 0.72, 0.03 (необязательно)")

        form.addRow("Эксперимент *", self.run_experiment)
        form.addRow("Номер запуска *", self.run_no)
        form.addRow("Статус * (ENUM)", self.run_status)
        form.addRow("Accuracy (0…1) *", self.run_accuracy)
        form.addRow("Длительность *", self.run_duration)
        form.addRow("Вектор признаков (массив)", self.run_vector)
        return tab

    # ------------------------------------------------------------ данные
    def _load_choices(self) -> None:
        try:
            models = self.db.list_models()
            experiments = self.db.list_experiments()
        except psycopg2.errors.UndefinedTable as exc:
            raise SchemaMissingError(
                "Схема cyberlab ещё не создана.\n"
                "Сначала нажмите «Создать схему и таблицы»."
            ) from exc

        self.exp_model.clear()
        self.exp_model.addItem("— без модели —", None)
        for model_id, name in models:
            self.exp_model.addItem(f"{model_id} — {name}", model_id)

        self.run_experiment.clear()
        if experiments:
            for experiment_id, title, attack in experiments:
                self.run_experiment.addItem(
                    f"{experiment_id} — {title} [{attack}]", experiment_id
                )
        else:
            self.run_experiment.addItem("— сначала добавьте эксперимент —", None)

    def _update_submit_text(self) -> None:
        names = ("Добавить модель", "Добавить эксперимент", "Добавить запуск")
        self.submit_button.setText(names[self.tabs.currentIndex()])

    def _submit(self) -> None:
        index = self.tabs.currentIndex()
        try:
            if index == 0:
                self._submit_model()
            elif index == 1:
                self._submit_experiment()
            else:
                self._submit_run()
        except ValueError as exc:
            QMessageBox.warning(self, "Проверьте данные", str(exc))
        except psycopg2.Error as exc:
            QMessageBox.critical(self, "Ошибка БД", format_db_error(exc))
        except Exception as exc:  # noqa: BLE001
            logger.exception("Неожиданная ошибка при вставке данных")
            QMessageBox.critical(self, "Ошибка", f"Не удалось добавить данные:\n{exc}")

    def _submit_model(self) -> None:
        model_id = self.db.insert_model(
            self.model_name.text().strip(),
            self.model_framework.currentText(),
            self.model_active.isChecked(),
        )
        QMessageBox.information(
            self, "Готово", f"Модель добавлена (model_id = {model_id})."
        )
        self.accept()

    def _submit_experiment(self) -> None:
        experiment_id = self.db.insert_experiment(
            title=self.exp_title.text().strip(),
            attack=self.exp_attack.currentText(),
            model_id=self.exp_model.currentData(),
            dataset_size=self.exp_dataset.value(),
            f1_score=self.exp_f1.value(),
            started_at=self.exp_started.dateTime().toPython(),
            tags=parse_list(self.exp_tags.text()),
            notes=self.exp_notes.text().strip() or None,
        )
        QMessageBox.information(
            self,
            "Готово",
            f"Эксперимент добавлен (experiment_id = {experiment_id}).",
        )
        self.accept()

    def _submit_run(self) -> None:
        experiment_id = self.run_experiment.currentData()
        if experiment_id is None:
            QMessageBox.warning(
                self,
                "Нет эксперимента",
                "Сначала добавьте эксперимент на вкладке «Эксперимент».",
            )
            return
        run_id = self.db.insert_run(
            experiment_id=experiment_id,
            run_no=self.run_no.value(),
            status=self.run_status.currentText(),
            accuracy=self.run_accuracy.value(),
            duration_sec=self.run_duration.value(),
            feature_vector=parse_vector(self.run_vector.text()),
        )
        QMessageBox.information(
            self, "Готово", f"Запуск добавлен (run_id = {run_id})."
        )
        self.accept()


class ViewDialog(QDialog):
    """Модальное окно сводной таблицы с фильтрами."""

    HEADERS = (
        "ID",
        "Эксперимент",
        "Атака",
        "Модель",
        "Дата начала",
        "Датасет",
        "F1",
        "Теги",
        "Запусков",
        "Лучшая accuracy",
    )

    def __init__(self, db: Database, parent: QWidget | None = None) -> None:
        super().__init__(parent)
        self.db = db
        self.load_failed = False
        self.setWindowTitle("Показать данные")
        self.setModal(True)
        self.resize(1000, 520)
        self.setMinimumSize(820, 420)

        layout = QVBoxLayout(self)
        filters = QGroupBox("Фильтры")
        filter_layout = QHBoxLayout(filters)

        self.attack_filter = QComboBox()
        self.attack_filter.addItem("Все атаки", None)
        for attack in ATTACK_TYPES:
            self.attack_filter.addItem(attack, attack)

        self.date_check = QCheckBox("С даты:")
        self.date_edit = QDateEdit(QDate.currentDate().addMonths(-1))
        self.date_edit.setCalendarPopup(True)
        self.date_edit.setDisplayFormat("dd.MM.yyyy")
        self.date_edit.setEnabled(False)

        self.f1_check = QCheckBox("F1 не ниже:")
        self.f1_spin = QDoubleSpinBox()
        self.f1_spin.setRange(0.0, 1.0)
        self.f1_spin.setDecimals(2)
        self.f1_spin.setSingleStep(0.05)
        self.f1_spin.setValue(0.80)
        self.f1_spin.setEnabled(False)

        apply_button = QPushButton("Применить")

        filter_layout.addWidget(QLabel("Тип атаки:"))
        filter_layout.addWidget(self.attack_filter)
        filter_layout.addSpacing(8)
        filter_layout.addWidget(self.date_check)
        filter_layout.addWidget(self.date_edit)
        filter_layout.addSpacing(8)
        filter_layout.addWidget(self.f1_check)
        filter_layout.addWidget(self.f1_spin)
        filter_layout.addStretch()
        filter_layout.addWidget(apply_button)
        layout.addWidget(filters)

        self.table = QTableWidget(0, len(self.HEADERS))
        self.table.setHorizontalHeaderLabels(self.HEADERS)
        self.table.setEditTriggers(QTableWidget.NoEditTriggers)
        self.table.setSelectionBehavior(QTableWidget.SelectRows)
        self.table.setAlternatingRowColors(True)
        self.table.verticalHeader().setVisible(False)
        header = self.table.horizontalHeader()
        header.setSectionResizeMode(QHeaderView.ResizeToContents)
        header.setSectionResizeMode(1, QHeaderView.Stretch)
        layout.addWidget(self.table)

        bottom = QHBoxLayout()
        self.count_label = QLabel("Найдено экспериментов: 0")
        self.count_label.setStyleSheet("color: #555;")
        bottom.addWidget(self.count_label)
        bottom.addStretch()
        close_button = QPushButton("Закрыть")
        bottom.addWidget(close_button)
        layout.addLayout(bottom)

        self.date_check.toggled.connect(self.date_edit.setEnabled)
        self.f1_check.toggled.connect(self.f1_spin.setEnabled)
        apply_button.clicked.connect(self._load)
        close_button.clicked.connect(self.accept)

        self._load()

    def _load(self) -> None:
        attack = self.attack_filter.currentData()
        date_from = (
            self.date_edit.date().toPython() if self.date_check.isChecked() else None
        )
        min_f1 = self.f1_spin.value() if self.f1_check.isChecked() else None
        try:
            rows = self.db.fetch_summary(
                attack=attack, date_from=date_from, min_f1=min_f1
            )
        except psycopg2.Error as exc:
            self.load_failed = True
            QMessageBox.critical(self, "Ошибка БД", format_db_error(exc))
            return
        self.load_failed = False

        self.table.setRowCount(0)
        self.table.setRowCount(len(rows))
        for row_index, row in enumerate(rows):
            (
                experiment_id,
                title,
                attack_value,
                model_name,
                started_at,
                dataset_size,
                f1_score,
                tags,
                runs_count,
                best_accuracy,
            ) = row
            values = (
                str(experiment_id),
                title,
                attack_value,
                model_name,
                started_at.strftime("%d.%m.%Y %H:%M") if started_at else "—",
                f"{dataset_size:,}".replace(",", " "),
                f"{float(f1_score):.4f}" if f1_score is not None else "—",
                tags or "—",
                str(runs_count),
                f"{float(best_accuracy):.4f}" if best_accuracy is not None else "—",
            )
            for column, value in enumerate(values):
                item = QTableWidgetItem(value)
                if column in (0, 5, 6, 8, 9):
                    item.setTextAlignment(Qt.AlignRight | Qt.AlignVCenter)
                item.setToolTip(value)
                self.table.setItem(row_index, column, item)

        self.count_label.setText(f"Найдено экспериментов: {len(rows)}")


def main() -> None:
    setup_logging()
    logger.info("Запуск приложения")
    app = QApplication(sys.argv)
    app.setApplicationName("LR1 PostgreSQL")
    app.setStyle("Fusion")
    window = MainWindow()
    window.show()
    exit_code = app.exec()
    logger.info("Завершение приложения")
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
