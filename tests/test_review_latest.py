from datetime import datetime, timezone

from sqlalchemy import create_engine, event
from sqlalchemy.orm import Session

from isp_platform.database import Base
from isp_platform.models import Scan, Server
from isp_platform.services.dashboard_service import _latest_scan_per_server


def test_latest_only_fetches_one_scan_per_host():
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    now = datetime.now(timezone.utc)
    with Session(engine) as db:
        db.add_all([Server(id=i, hostname=f"lab-{i}") for i in (1, 2)])
        db.flush()
        for i in (1, 2):
            for n in range(4):
                db.add(Scan(server_id=i, scanned_at=now, is_demo=bool(n % 2), id=i * 10 + n))
        db.commit()
    with Session(engine) as db:
        seen = []

        @event.listens_for(db, "loaded_as_persistent")
        def count(session, obj):
            if isinstance(obj, Scan):
                seen.append(obj.id)

        latest = _latest_scan_per_server(db, [1, 2])
        assert sorted(seen) == [13, 23]
        assert latest[2].id == 23
        assert _latest_scan_per_server(db, [1], data_source="real")[1].id == 12
        assert _latest_scan_per_server(db, [2], data_source="demo")[2].id == 23
        assert _latest_scan_per_server(db, []) == {}
    engine.dispose()
