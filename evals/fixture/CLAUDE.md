# shopdesk

Small order-management service. Python 3.12, standard library only so far, tests with pytest (`pytest -q`).
Keep modules small; HTTP handling lives in `shopdesk/http_api.py`, persistence in `shopdesk/storage.py`.
