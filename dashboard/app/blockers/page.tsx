"use client";

import { BlockerList } from "@/components/blocker-list";
import { Empty, Loading, Panel } from "@/components/parts";
import { useLive } from "@/lib/live";

export default function Blockers() {
  const { data } = useLive("/api/blockers");
  if (!data) return <Loading lines={4} />;
  const stops = data.filter((blocker) => blocker.stops);
  const waits = data.filter((blocker) => !blocker.stops);
  if (data.length === 0) {
    return (
      <Panel title="Nothing waits for you" flush>
        <Empty title="All clear">Missing access, failed runs, broken updates and pull requests that need you show up here.</Empty>
      </Panel>
    );
  }
  return (
    <>
      {stops.length > 0 && (
        <Panel title="Stops work" about="Mendwire cannot go on with these before you do something" flush>
          <BlockerList blockers={stops} />
        </Panel>
      )}
      {waits.length > 0 && (
        <Panel title="Can wait" about="The rest of the work goes on without these" flush>
          <BlockerList blockers={waits} />
        </Panel>
      )}
    </>
  );
}
