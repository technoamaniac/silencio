// The front door: an admin goes to Live, a device that never passed the check goes to Setup, everyone else to the overview.
import { deviceCheck, getJSON, hasPassed } from "/shared.js";

let status = null;
try {
  status = await getJSON("/api/status");
} catch {
  // Without a status the overview shows the error.
}

if (status?.admin?.signedIn) {
  location.replace("/live/");
} else if (status && !hasPassed() && (await deviceCheck(status)) !== "ok") {
  location.replace("/setup/");
} else {
  location.replace("/overview/");
}
