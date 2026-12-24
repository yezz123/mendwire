// The mark that docs/logo/draw.py draws, in the colors of the page.
const petals = [
  "M7.5 88C32.56 69.01 47.12 25.89 33.5 11C13.64 14.59 -0.92 57.71 7.5 88Z",
  "M33.5 11C19.46 25.28 32.62 67.28 57 86C66.34 56.72 53.18 14.72 33.5 11Z",
  "M43 86C67.38 67.28 80.54 25.28 66.5 11C46.82 14.72 33.66 56.72 43 86Z",
  "M66.5 11C52.88 25.89 67.44 69.01 92.5 88C100.92 57.71 86.36 14.59 66.5 11Z",
];

export function Mark({ className }: { className?: string }) {
  return (
    <svg viewBox="0 0 100 100" className={className} aria-hidden="true">
      <defs>
        {petals.slice(0, -1).map((petal, index) => (
          <clipPath key={petal} id={`petal-${index}`}>
            <path d={petal} />
          </clipPath>
        ))}
      </defs>
      <path fill="var(--petal)" d={petals.join("")} />
      <g fill="var(--overlap)">
        {petals.slice(1).map((petal, index) => (
          <path key={petal} clipPath={`url(#petal-${index})`} d={petal} />
        ))}
      </g>
    </svg>
  );
}
