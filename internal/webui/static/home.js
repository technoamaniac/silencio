// The front door: an admin goes to Live, everyone else to Setup, the only page open to a device.
import { getJSON } from "/shared.js";

let status = null;
try {
  status = await getJSON("/api/status");
} catch {
  // Without a status the setup page shows the error.
}

if (status?.admin?.signedIn) {
  location.replace("/live/");
} else {
  location.replace("/setup/");
}
