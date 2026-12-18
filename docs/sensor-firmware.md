# Sensor firmware API

Upload the binary through the existing Files interface. Register the file as a sensor release through `POST /manage/sensor-firmware/releases` with `file`, `product`, `hardware_revision`, `fuota_profile` and `version`. Radar product 257 supports the `direct` and `expander` boot profiles. The file's ESP32-S3 application descriptor must match the product, version and OTA profile. A release records the immutable file size and SHA-256.

Create an assignment with `POST /manage/sensor-firmware/{gateway}/assignments`. Supply a fresh 32-digit lowercase hex `id`, the release ID, sensor `device` and credential `generation`. Reuse the same ID when retrying submission. Use a new ID for a new attempt. The server checks the current registration and the Gateway's last confirmed firmware inventory before accepting a compatible upgrade. Optional lab faults are `corrupt_first_chunk` and `unavailable`.

Use `GET /manage/sensor-firmware/{gateway}/assignments` to read recorded results and `POST /manage/sensor-firmware/{gateway}/assignments/{id}/cancel` to request cancellation. If activation is already authorised the sensor's installation and confirmation result can still arrive.

A Gateway advertises `sensor_firmware.version = 1` in its authenticated heartbeat. The reply includes up to four `assignments`. Each carries the exact transfer size, digest, chunk geometry, sensor identity and compatibility requirements. The authenticated owning Gateway fetches `GET /api/sensor-firmware/chunk?assignment={id}&index={zero-based index}`. A successful response is HTTP 206 with an exact `Content-Range` and a fixed `Content-Length`.

The Gateway reports one event per heartbeat using `sensor_firmware.report` with `id`, `sequence`, `stage` and `bytes`. It includes `running_version` once known. The portal returns a receipt with the accepted ID and sequence. Retransmit the same event until its receipt arrives. A transfer report cannot confirm installation. Confirmation requires the assigned target version and the full image byte count.
