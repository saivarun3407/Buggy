import React from "react";
import { Text, Box, useStdout } from "ink";

// ── Buggy's mark: a beetle, with the name beside it ──────────────────
// The same mark the `buggy` launcher prints (clients/launcher/internal/ui).
const BUG_MARK = [
  "   \\  _  /",
  " .-'(_)'-.",
  "/ .--+--. \\",
  "| |  |  | |",
  "\\ '--+--' /",
  " '-.___.-'",
].join("\n");

const NAME = "B U G G Y";

/** Narrowest terminal that gets the mark; narrower ones get the name only. */
const MARK_MIN_WIDTH = 40;

// ── Responsive banner component ──────────────────────────────────────

export const Banner = React.memo(function Banner() {
  const { stdout } = useStdout();
  const cols = stdout?.columns ?? 80;

  if (cols >= MARK_MIN_WIDTH) {
    return (
      <Box flexDirection="row" alignItems="center" marginTop={1} marginBottom={1}>
        <Text color="red" bold>
          {BUG_MARK}
        </Text>
        <Box marginLeft={3}>
          <Text color="red" bold>
            {NAME}
          </Text>
        </Box>
      </Box>
    );
  }

  // Narrow terminal — the name only
  return (
    <Box marginTop={1} marginBottom={1}>
      <Text color="red" bold>
        {NAME}
      </Text>
    </Box>
  );
});
