import { useChat } from "@ai-sdk/react";

export function Chat() {
  const { messages } = useChat();
  return messages.map((message) => (
    // ruleid: javascript-ai-answer-as-html
    <p dangerouslySetInnerHTML={{ __html: message.content }} />
  ));
}

export function Plain() {
  const { messages } = useChat();
  // ok: javascript-ai-answer-as-html
  return messages.map((message) => <p>{message.content}</p>);
}
