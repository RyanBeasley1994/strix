import { createContext, useContext } from "react";

/** The run on screen. Steering must name it, or the server acts on the run it was launched with. */
export const RunNameContext = createContext<string | null>(null);

export const useRunName = () => useContext(RunNameContext);
