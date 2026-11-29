#!/usr/bin/env python3
"""Run a command on a terminal of its own, and type at its prompts.

usage: terminal.py [-t PROMPT ANSWER | -s PROMPT ANSWER]... -- COMMAND [ARG...]

The tests use this to try what ttp does on a real terminal, which is
where it asks for passphrases.  Each -t or -s waits, in turn, until
PROMPT has appeared in what the command wrote to the terminal since the
last answer, then types ANSWER and Enter.  An ANSWER of ^C types
Control-C instead.  -s is for a prompt whose answer is not echoed: it
waits for the command to turn the terminal's echo off before typing, as
a person only types once the prompt is there.

What the command wrote to the terminal, with carriage returns removed,
goes to standard output, followed by a line saying how the command
ended: "[exit N]", "[signal N]" or "[timed out]".
"""
import os
import pty
import select
import signal
import sys
import termios
import time

TIMEOUT = 30.0      # seconds, for the whole run
SETTLE = 5.0        # seconds, for the echo to be turned off


def echo_is_on(fd):
    """Whether the terminal echoes what is typed; None if it won't say."""
    try:
        return bool(termios.tcgetattr(fd)[3] & termios.ECHO)
    except termios.error:
        return None


def answer_prompt(fd, secret, answer):
    if secret:
        settled = time.time() + SETTLE
        while echo_is_on(fd) and time.time() < settled:
            time.sleep(0.02)
        if echo_is_on(fd) is None:
            time.sleep(1)
    if answer == '^C':
        os.write(fd, b'\x03')
    else:
        os.write(fd, answer.encode() + b'\n')


def main():
    args = sys.argv[1:]
    steps = []
    while args and args[0] in ('-t', '-s'):
        if len(args) < 3:
            sys.exit(__doc__)
        steps.append((args[0] == '-s', args[1].encode(), args[2]))
        args = args[3:]
    if len(args) < 2 or args[0] != '--':
        sys.exit(__doc__)
    command = args[1:]

    pid, fd = pty.fork()
    if pid == 0:
        # A command typed at a terminal starts with these signals as
        # they come.  python has set some to be ignored, and whatever
        # ran the tests may have too (a shell does for what it runs in
        # the background); a command keeps what it is started with.
        for name in ('SIGINT', 'SIGQUIT', 'SIGTERM', 'SIGHUP', 'SIGPIPE', 'SIGXFSZ'):
            if hasattr(signal, name):
                signal.signal(getattr(signal, name), signal.SIG_DFL)
        try:
            os.execvp(command[0], command)
        finally:
            os._exit(127)

    deadline = time.time() + TIMEOUT
    output = []
    recent = b''
    status = None
    timed_out = False
    while True:
        if steps and steps[0][1] in recent:
            secret, _, answer = steps.pop(0)
            answer_prompt(fd, secret, answer)
            recent = b''
        left = deadline - time.time()
        if left <= 0:
            timed_out = True
            os.kill(pid, signal.SIGKILL)
            break
        readable, _, _ = select.select([fd], [], [], min(left, 0.2))
        if readable:
            # The end of the terminal's output is an error on Linux, and
            # an empty read elsewhere.
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b''
            if not data:
                break
            output.append(data)
            recent += data
        elif status is not None:
            # The command has ended, and has nothing more to say.
            break
        else:
            ended, result = os.waitpid(pid, os.WNOHANG)
            if ended:
                status = result
    if status is None:
        _, status = os.waitpid(pid, 0)

    sys.stdout.buffer.write(b''.join(output).replace(b'\r', b''))
    if timed_out:
        how = '[timed out]'
    elif os.WIFSIGNALED(status):
        how = '[signal %d]' % os.WTERMSIG(status)
    else:
        how = '[exit %d]' % os.WEXITSTATUS(status)
    sys.stdout.buffer.write(('\n' + how + '\n').encode())


if __name__ == '__main__':
    main()
