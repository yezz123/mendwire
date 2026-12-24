import Link from "next/link";

import { Empty } from "@/components/parts";

export default function NotFound() {
  return (
    <Empty title="There is no such page">
      <Link href="/" className="underline underline-offset-4">
        Go to the overview
      </Link>
    </Empty>
  );
}
