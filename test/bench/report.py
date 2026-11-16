#!/usr/bin/env python3
"""Markdown report of a bench run.

    report.py matrix results.json "fork abc123, panel def456"
"""
import json
import sys

LABELS = {
    "baseline": "без помех",
    "delay": "задержка 100±20 мс в каждую сторону",
    "loss5": "потери 5 % в обе стороны",
    "loss20": "потери 20 % в обе стороны",
    "reorder": "перестановка 25 % (задержка 30 мс)",
    "dup": "дублирование 5 %",
    "mtu1300": "MTU пути 1300",
    "blackout-start": "первые 20 с не проходит ничего",
    "outage-down": "40 с не доходит сервер → клиент",
    "outage-up": "40 с не доходит клиент → сервер",
}


def matrix(path, builds):
    rows = [json.loads(l) for l in open(path, encoding="utf-8") if l.strip()]
    out = [
        "# Стенд: туннель в плохой сети",
        "",
        f"Сборки: {builds}. Сервер — ядро-форк; клиенты — официальный amneziawg-go и форк, конфиги из генератора панели (уровень 3.1).",
        "Это эмуляция на маршрутизаторе в Docker (impair через NFQUEUE), а не измерение ТСПУ.",
        "",
        "Подключение — секунд от `awg-quick up` (или от снятия помехи) до первого ответа ping через туннель; "
        "восстановление — от конца обрыва до первого ответа. Мбит/с — загрузка 1 МБ через туннель. "
        "Initial: сколько раз клиент начинал QUIC-попытку (серий Initial) / сколько разных DCID / сколько серий после первого ответа сервера.",
        "",
        "| Условие | Клиент | Итог | Подключение, с | Восстановление, с | Мбит/с | Датаграммы вверх: ушло / дошло | вниз: ушло / дошло | Initial: серий / DCID / после ответа | Не-Initial long header | Макс. датаграмма |",
        "|---|---|---|---|---|---|---|---|---|---|---|",
    ]
    for r in rows:
        w = r["wire"]
        out.append(
            f"| {LABELS.get(r['condition'], r['condition'])} | {r['client']} | {'✅' if r['ok'] else '❌'} "
            f"| {r['connect_s']} | {r['recover_s']} | {r['mbps_1m']} "
            f"| {w['up_sent']} / {w['up_arrived']} | {w['down_sent']} / {w['down_arrived']} "
            f"| {w['initial_flights']} / {w['initial_dcids']} / {w['initial_flights_after_answer']} "
            f"| {w['long_not_initial']} | {w['max_datagram']} |"
        )
    print("\n".join(out))


if __name__ == "__main__":
    if sys.argv[1] == "matrix":
        matrix(sys.argv[2], sys.argv[3])
