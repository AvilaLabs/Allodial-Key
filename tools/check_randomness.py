#!/usr/bin/env python3
"""Does the firmware that was built, and not only its source, take its seeds from the chip's noise source?

  python3 tools/check_randomness.py build/jade.elf esp32 [--release sdkconfig]

In 2021 a build mistake in another wallet's firmware put a weak software generator in the place of the hardware one.
The source looked right, and nobody saw it for five years.  So this follows the calls in the finished program, from
making new seed words down to the register the noise is read from, and fails if one is missing.  With --release, also if
the build has a setting that gives everybody the same seed or lets the computer load one.

It says nothing about how good the noise is: the device tests that itself (main/random.c)."""

import argparse
import re
import subprocess
import sys

TOOLS = {'esp32': 'xtensa-esp32-elf-', 'esp32s3': 'xtensa-esp32s3-elf-'}
REGISTER = {'esp32': 0x60035144, 'esp32s3': 0x6003507c}       # WDEV_RND_REG in ESP-IDF's soc/wdev_reg.h
CALLS = [('keychain_get_new_mnemonic', 'get_random'), ('get_random', 'get_random_internal'),
         ('get_random_internal', 'esp_fill_random'), ('esp_fill_random', 'esp_random'),
         ('random_start_collecting', 'bootloader_random_enable'), ('random_start_collecting', 'esp_random'),
         ('app_main', 'random_start_collecting')]
NEVER = ('CONFIG_DEBUG_MODE', 'CONFIG_DEBUG_UNATTENDED_CI', 'CONFIG_LIBJADE', 'CONFIG_JADE_QA')


def run(*cmd) -> str:
    return subprocess.run(cmd, check=True, capture_output=True, text=True).stdout


def problems(elf: str, chip: str) -> list:
    tool, found = TOOLS[chip], []
    symbols = [line.split() for line in run(tool + 'nm', elf).splitlines()]
    where = {}
    for s in symbols:
        if len(s) == 3 and s[1] in 'tT':
            where.setdefault(s[2], []).append(s[0])
    code = {}
    for name in {n for pair in CALLS for n in pair}:
        if len(where.get(name, [])) != 1:
            found.append(f'{name} is in the program {len(where.get(name, []))} times, not once')
        else:
            text = run(tool + 'objdump', '-d', elf, '--disassemble=' + name)
            code[name] = [line for line in text.splitlines() if re.match(r'\s*[0-9a-f]{8}:\t', line)]
    for caller, callee in CALLS:
        if caller in code and callee in code and not any(f'<{callee}>' in line for line in code[caller]):
            found.append(f'{caller} does not call {callee}')
    register = f'({REGISTER[chip]:x} '
    if 'esp_random' in code and not any(register in line or line.rstrip().endswith(register.strip() + ')')
                                        for line in code['esp_random']):
        found.append(f'esp_random does not read the noise register {REGISTER[chip]:#x}')
    return found


def settings(sdkconfig: str) -> list:
    with open(sdkconfig) as f:
        on = {line.split('=')[0] for line in f if '=' in line and not line.startswith('#')}
    return [f'{name} is on' for name in NEVER if name in on]


def main() -> int:
    p = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    p.add_argument('elf')
    p.add_argument('chip', choices=tuple(TOOLS))
    p.add_argument('--release', metavar='SDKCONFIG')
    a = p.parse_args()
    found = problems(a.elf, a.chip) + (settings(a.release) if a.release else [])
    for f in found:
        print('randomness:', f)
    if not found:
        print('randomness: new seeds come from the noise register')
    return 1 if found else 0


if __name__ == '__main__':
    sys.exit(main())
