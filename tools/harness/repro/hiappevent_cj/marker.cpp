/* Trivial TU used to test whether a .so that merely NEEDs libhiappevent_base
 * loads cleanly. Isolates "our object is malformed" from "the dependency chain
 * trips musl's loader".
 */
extern "C" int wt_probe_marker(void) { return 42; }
