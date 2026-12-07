"""AArch64 Advanced SIMD crypto instructions for the C emitter."""
import re

_REG = r"v([0-9]|[12][0-9]|3[01])"
_AES = re.compile(rf"{_REG}\.16b\s*,\s*{_REG}\.16b")
_PMULL = re.compile(rf"{_REG}\.(1q|8h)\s*,\s*{_REG}\.(1d|2d|8b|16b)\s*,\s*{_REG}\.\4")


def crypto_simd(m: str, text: str) -> str | None:
    if m in ('aese', 'aesd', 'aesmc', 'aesimc'):
        match = _AES.fullmatch(text.strip())
        if not match:
            return None
        dst, src = match.groups()
        if m in ('aese', 'aesd'):
            helper, inverse = 'aes_round', int(m == 'aesd')
        else:
            helper, inverse = 'aes_mix', int(m == 'aesimc')
        return f'a64_crypto_{helper}(cpu->simd[{dst}], cpu->simd[{src}], {inverse});'

    if m in ('pmull', 'pmull2'):
        match = _PMULL.fullmatch(text.strip())
        if not match:
            return None
        dst, out_form, lhs, in_form, rhs = match.groups()
        word = int(m == 'pmull2')
        if out_form == '1q' and in_form == ('1d', '2d')[word]:
            helper = 'pmull64'
        elif out_form == '8h' and in_form == ('8b', '16b')[word]:
            helper = 'pmull8'
        else:
            return None
        return f'a64_crypto_{helper}(cpu->simd[{dst}], cpu->simd[{lhs}][{word}], cpu->simd[{rhs}][{word}]);'

    return None
