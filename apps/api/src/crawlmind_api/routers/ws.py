"""
WebSocket Live Telemetry Router.
Supports both global '/ws/crawl' / '/ws/crawl/all' streams and per-job '/ws/crawl/{job_id}'.
"""

from fastapi import APIRouter, WebSocket, WebSocketDisconnect

from crawlmind_api.core.telemetry import telemetry_bus

router = APIRouter(tags=["WebSockets"])


async def _stream_channel(websocket: WebSocket, channel: str) -> None:
    await websocket.accept()
    queue = telemetry_bus.subscribe(channel)

    try:
        await websocket.send_json(
            {
                "event_type": "CONNECTED",
                "job_id": channel,
                "message": f"Connected to live telemetry stream ({channel})",
            }
        )

        # Replay recent buffered events immediately on connect
        for past_event in telemetry_bus.get_recent(job_id=channel, limit=25):
            await websocket.send_json(past_event)

        while True:
            event = await queue.get()
            await websocket.send_json(event)
            if channel != "all" and event.get("event_type") in ("JOB_FINISHED", "JOB_CANCELLED"):
                break
    except WebSocketDisconnect:
        pass
    finally:
        telemetry_bus.unsubscribe(channel, queue)


@router.websocket("/ws/crawl")
async def websocket_global_telemetry(websocket: WebSocket):
    await _stream_channel(websocket, "all")


@router.websocket("/ws/crawl/{job_id}")
async def websocket_crawl_telemetry(websocket: WebSocket, job_id: str):
    await _stream_channel(websocket, job_id)
