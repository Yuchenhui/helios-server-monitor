/**
 * Server-anchored clock. Ages are computed against the server's `now` plus
 * monotonic elapsed time, so a skewed browser clock cannot make a silent node
 * look fresh. Before the first sync it falls back to the local clock.
 */
export class ServerClock {
  private anchorMs = 0;
  private anchorMono = 0;
  private hasAnchor = false;

  sync(serverNow: string): void {
    const parsed = Date.parse(serverNow);
    if (Number.isNaN(parsed)) return;
    this.anchorMs = parsed;
    this.anchorMono = now();
    this.hasAnchor = true;
  }

  get synced(): boolean {
    return this.hasAnchor;
  }

  now(): number {
    if (!this.hasAnchor) return Date.now();
    return this.anchorMs + (now() - this.anchorMono);
  }
}

function now(): number {
  return typeof performance !== "undefined" ? performance.now() : Date.now();
}
