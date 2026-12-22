import type { Row } from '../lib/server/core';

// Test clients return parsed JSON or plain text. Each test asserts the shape it expects.
export type ApiBody = Row & string;
export type { Row };
