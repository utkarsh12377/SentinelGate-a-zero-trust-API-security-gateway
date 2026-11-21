import { useEffect, useState } from "react";

/**
 * Chart colours come from the CSS custom properties in styles.css (validated
 * light and dark steps). SVG presentation attributes cannot use var(), so the
 * resolved values are read here and re-read when the colour scheme changes.
 */
export interface ChartTheme {
  series1: string;
  series2: string;
  grid: string;
  axis: string;
  muted: string;
  textSecondary: string;
  surface: string;
  hover: string;
}

function read(): ChartTheme {
  const style = getComputedStyle(document.documentElement);
  const v = (name: string) => style.getPropertyValue(name).trim();
  return {
    series1: v("--series-1"),
    series2: v("--series-2"),
    grid: v("--grid"),
    axis: v("--axis"),
    muted: v("--text-muted"),
    textSecondary: v("--text-secondary"),
    surface: v("--surface-1"),
    hover: v("--hover"),
  };
}

export function useChartTheme(): ChartTheme {
  const [theme, setTheme] = useState(read);
  useEffect(() => {
    const media = window.matchMedia("(prefers-color-scheme: dark)");
    const update = () => setTheme(read());
    media.addEventListener("change", update);
    return () => media.removeEventListener("change", update);
  }, []);
  return theme;
}

export const compact = new Intl.NumberFormat(undefined, { notation: "compact" });
export const whole = new Intl.NumberFormat();
