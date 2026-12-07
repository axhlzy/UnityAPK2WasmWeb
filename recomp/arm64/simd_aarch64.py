"""AArch64 Advanced SIMD integer lane operations for the C emitter."""
import re
import struct

_WIDTH = dict(b=8, h=16, s=32, d=64)
_FORM = re.compile(r"v(\d+)\.(?:(\d+)([bhsd])|([bhsd])\[(0x[0-9a-f]+|\d+)\])")


def _width(form):
    return _WIDTH[form[3] or form[4]]


def _lane(form, i):
    w = _width(form)
    word, shift = divmod(i * w, 64)
    return f"(uint{w}_t)(cpu->simd[{form[1]}][{word}] >> {shift})"


def _put(reg, width, lanes):
    words = [[], []]
    for i, expr in enumerate(lanes):
        word, shift = divmod(i * width, 64)
        words[word].append(f"((uint64_t)(uint{width}_t)({expr}) << {shift})")
    lo, hi = (' | '.join(w) or '0u' for w in words)
    return f"uint64_t lo = {lo}, hi = {hi}; cpu->simd[{reg}][0] = lo; cpu->simd[{reg}][1] = hi;"


def _gpr(name):
    if name in ('xzr', 'wzr'):
        return '0u'
    match = re.fullmatch(r'[wx](\d+)', name)
    return f'cpu->x[{match[1]}]' if match else None


def float_simd(m, text):
    args = [x.strip() for x in text.split(',')]
    if len(args) < 2:
        return None
    forms = [_FORM.fullmatch(x) for x in args]
    scalar = re.fullmatch(r'([sd])(\d+)', args[0])
    if m == 'fcvtn' and forms[0] and forms[1] and forms[0].group(2, 3) == ('4', 'h') and forms[1].group(2, 3) == ('4', 's'):
        return _put(forms[0][1], 16, [f'f32_to_half({_lane(forms[1], i)})' for i in range(4)])
    if m in ('fcvtn', 'fcvtn2', 'fcvtl', 'fcvtl2') and forms[0] and forms[1] and forms[0][2] and forms[1][2]:
        dst, src = forms[:2]
        if m.startswith('fcvtn') and src.group(2, 3) == ('2', 'd'):
            values = [f'box_s((float)unbox_d({_lane(src, i)}))' for i in range(2)]
            if m.endswith('2') and dst.group(2, 3) == ('4', 's'):
                return f'cpu->simd[{dst[1]}][1] = (uint64_t){values[0]} | ((uint64_t){values[1]} << 32);'
            if m == 'fcvtn' and dst.group(2, 3) == ('2', 's'):
                return _put(dst[1], 32, values)
        if m.startswith('fcvtl') and dst.group(2, 3) == ('4', 's') and src.group(2, 3) == ('8' if m.endswith('2') else '4', 'h'):
            start = 4 if m.endswith('2') else 0
            return _put(dst[1], 32, [f'half_to_f32({_lane(src, i + start)})' for i in range(4)])
    dst = forms[0]
    if dst and dst[2] and dst[3] in 'sd':
        reg, count, fmt = dst[1], int(dst[2]), dst[3]
    elif scalar:
        reg, count, fmt = scalar[2], 1, scalar[1]
    else:
        return None
    w = _WIDTH[fmt]

    def read(index, i):
        arg, form = args[index], forms[index]
        if form:
            kind = form[3] or form[4]
            idx = int(form[5], 0) if form[5] is not None else i
            if kind not in 'sd' or form[2] and idx >= int(form[2]):
                raise ValueError('incompatible floating-point lane')
            return f'unbox_{kind}({_lane(form, idx)})'
        s = re.fullmatch(r'([sd])(\d+)', arg)
        if s:
            return f'unbox_{s[1]}(cpu->simd[{s[2]}][0])'
        return float(arg[1:]).hex()

    if m == 'fmov' and dst and args[1].startswith('#'):
        value = int.from_bytes(struct.pack('<f' if fmt == 's' else '<d', float(args[1][1:])), 'little')
        return _put(reg, w, [f'UINT64_C({value})'] * count)
    if m in ('frsqrte', 'frsqrts') and fmt == 's':
        values = [f"box_s(recpsqrt_estimate({read(1, i)}))" if m == 'frsqrte' else
                  f"box_s(recpsqrt_step({read(1, i)}, {read(2, i)}))" for i in range(count)]
        return _put(reg, w, values)
    if m in ('scvtf', 'ucvtf') and dst and forms[1] and forms[1].group(2, 3) == dst.group(2, 3):
        ty = ('int' if m == 'scvtf' else 'uint') + f'{w}_t'
        fp = 'float' if fmt == 's' else 'double'
        scale = '' if len(args) == 2 else f' * 0x1p-{int(args[2][1:], 0)}' + ('f' if fmt == 's' else '')
        return _put(reg, w, [f'box_{fmt}(({fp})({ty})({_lane(forms[1], i)}){scale})' for i in range(count)])
    if m == 'frecpe' and fmt == 's' and dst and forms[1] and forms[1].group(2, 3) == dst.group(2, 3):
        return _put(reg, w, [f'recip_estimate_s({_lane(forms[1], i)})' for i in range(count)])
    if m == 'frecps' and fmt == 's' and len(args) == 3:
        return _put(reg, w, [f'box_s(recip_step_s({read(1, i)}, {read(2, i)}))' for i in range(count)])
    if m == 'faddp' and scalar and forms[1] and forms[1][2] == '2':
        return _put(reg, w, [f'box_{fmt}({read(1, 0)} + {read(1, 1)})'])
    if m in ('frintp', 'frintn', 'frintm', 'frinta'):
        fn = {'frintp': '__builtin_ceil', 'frintn': 'nearest_even',
              'frintm': '__builtin_floor', 'frinta': 'nearest_away'}[m]
        return _put(reg, w, [f'box_{fmt}({fn}({read(1, i)}))' for i in range(count)])
    if m in ('fmla', 'fmls') and len(args) == 3:
        sign = '-' if m == 'fmls' else ''
        fma = 'fp_fmaf' if fmt == 's' else 'fp_fma'
        return _put(reg, w, [f'box_{fmt}({fma}({sign}({read(1, i)}), {read(2, i)}, {read(0, i)}))'
                             for i in range(count)])
    if scalar and m in ('fmadd', 'fmsub', 'fnmadd', 'fnmsub') and len(args) == 4:
        fma = 'fp_fmaf' if fmt == 's' else 'fp_fma'
        a = '-' if m in ('fmsub', 'fnmadd') else ''
        c = '-' if m in ('fnmadd', 'fnmsub') else ''
        return _put(reg, w, [f'box_{fmt}({fma}({a}({read(1, 0)}), {read(2, 0)}, {c}({read(3, 0)})))'])
    allowed = ('fadd', 'fsub', 'fmul', 'fnmul', 'fdiv', 'faddp', 'fminp', 'fmaxp', 'fabd', 'fneg', 'fabs', 'fsqrt', 'fcvtl',
               'fmax', 'fmin', 'fmaxnm', 'fminnm', 'fcmeq', 'fcmgt', 'fcmge', 'fcmle', 'fcmlt', 'fcvtzu', 'fcvtzs')
    if m not in allowed:
        return None
    values = []
    for i in range(count):
        if m in ('faddp', 'fminp', 'fmaxp'):
            if len(args) != 3 or count < 2:
                return None
            index, lane = divmod(i, count // 2)
            a, b = read(index + 1, lane * 2), read(index + 1, lane * 2 + 1)
            expr = f'{a} + {b}' if m == 'faddp' else f'fp_{m[1:4]}({a}, {b})'
        else:
            x = read(1, i)
            scale = len(args) == 3 and m in ('fcvtzu', 'fcvtzs') and args[2].startswith('#')
            y = read(2, i) if len(args) == 3 and not scale else None
            if m.startswith('fcm'):
                op = {'fcmeq': '==', 'fcmgt': '>', 'fcmge': '>=', 'fcmle': '<=', 'fcmlt': '<'}[m]
                values.append(f'({x} {op} {y} ? UINT64_MAX : 0u)')
                continue
            if m in ('fcvtzu', 'fcvtzs'):
                if scale:
                    x = f'((double)({x}) * 0x1p{int(args[2][1:], 0)})'
                signed = m == 'fcvtzs'
                prefix = 'INT' if signed else 'UINT'
                lo, hi = (f'INT{w}_MIN' if signed else '0u'), f'{prefix}{w}_MAX'
                bound = f'0x1p{w - signed}'
                lower = f'-{bound}' if signed else '0.0'
                ty = ('int' if signed else 'uint') + f'{w}_t'
                values.append(f'({x} != {x} ? 0u : {x} <= {lower} ? {lo} : {x} >= {bound} ? {hi} : ({ty}){x})')
                continue
            if m in ('fadd', 'fsub', 'fmul', 'fdiv'):
                op = {'fadd': '+', 'fsub': '-', 'fmul': '*', 'fdiv': '/'}[m]
                expr = f'{x} {op} {y}'
            elif m == 'fnmul':
                expr = f'-({x} * {y})'
            elif m in ('fmax', 'fmin', 'fmaxnm', 'fminnm'):
                expr = f'fp_{m[1:4]}({x}, {y})'
                if m.endswith('nm'):
                    expr = f'({x} != {x} ? {y} : {y} != {y} ? {x} : {expr})'
            else:
                suffix = 'f' if fmt == 's' else ''
                expr = {'fabd': f'__builtin_fabs{suffix}({x} - {y})',
                        'fabs': f'__builtin_fabs{suffix}({x})', 'fneg': f'-({x})',
                        'fsqrt': f'__builtin_sqrt{suffix}({x})', 'fcvtl': x}[m]
        values.append(f'box_{fmt}({expr})')
    return _put(reg, w, values)


def _table_lookup(text):
    match = re.fullmatch(
        r'v(\d+)\.(8|16)b\s*,\s*\{\s*(v\d+\.16b(?:\s*,\s*v\d+\.16b){0,3})\s*\}\s*,\s*v(\d+)\.\2b',
        text)
    if not match:
        return None
    reg, count, table_list, index = match.groups()
    tables = [int(v) for v in re.findall(r'v(\d+)', table_list)]
    first = tables[0]
    if tables != [(first + i) % 32 for i in range(len(tables))]:
        return None
    if len(tables) == 1:
        return _put(reg, 8, [f'lookup_byte(cpu->simd[{first}], cpu->simd[{index}][{i // 8}] >> {(i % 8) * 8})'
                             for i in range(int(count))])

    table_reg = f'{first}u + (byte >> 4)'
    if first + len(tables) > 32:
        table_reg = f'({table_reg}) & 31u'
    code, words = [], []
    for word in range(int(count) // 8):
        out = f'table_out{word}'
        words.append(out)
        code.extend((f'uint64_t {out} = 0;', '{',
                     f'uint64_t indices = cpu->simd[{index}][{word}];',
                     'for (unsigned shift = 0; shift < 64; shift += 8) {',
                     'unsigned byte = (uint8_t)(indices >> shift);',
                     f'if (byte < {16 * len(tables)}u)',
                     f'{out} |= (uint64_t)lookup_byte(cpu->simd[{table_reg}], byte & 15u) << shift;',
                     '} }'))
    return ' '.join([*code, _put(reg, 64, words)])


def integer_simd(m, text):
    if m == 'tbl':
        return _table_lookup(text)
    if m == 'cmeq':
        scalar = re.fullmatch(r'd(\d+),\s*d(\d+),\s*(?:d(\d+)|#0)', text)
        if scalar:
            reg, lhs, rhs = scalar.groups()
            right = f'cpu->simd[{rhs}][0]' if rhs else '0u'
            return _put(reg, 64, [f'cpu->simd[{lhs}][0] == {right} ? UINT64_MAX : 0u'])
    args = [x.strip() for x in text.split(',')]
    forms = [_FORM.fullmatch(x) for x in args]
    dst = forms[0]
    if len(forms) < 2:
        return None
    src = forms[1]
    if m in ('mov', 'ins') and dst and dst[5] is not None:
        value = _lane(src, int(src[5], 0)) if src and src[5] is not None else _gpr(args[1])
        if value is not None:
            w = _width(dst)
            word, shift = divmod(int(dst[5], 0) * w, 64)
            mask = ((1 << 64) - 1) ^ (((1 << w) - 1) << shift)
            reg = f'cpu->simd[{dst[1]}][{word}]'
            return f'{reg} = ({reg} & UINT64_C({mask})) | ((uint64_t)(uint{w}_t)({value}) << {shift});'
    if m in ('mov', 'umov', 'smov') and src and src[5] is not None:
        reg = _gpr(args[0])
        if reg:
            if reg == '0u':
                return ''
            value = _lane(src, int(src[5], 0))
            if m == 'smov':
                value = f'(int{_width(src)}_t)({value})'
            return f"{reg} = (uint{32 if args[0][0] == 'w' else 64}_t)({value});"
    if m == 'dup' and dst and dst[2]:
        value = _lane(src, int(src[5], 0)) if src and src[5] is not None else _gpr(args[1])
        if value is not None:
            return _put(dst[1], _width(dst), [value] * int(dst[2]))
    if m == 'uminv' and src and src[2]:
        reg = re.fullmatch(r'([bhs])(\d+)', args[0])
        if reg and _width(src) == _WIDTH[reg[1]]:
            w = _width(src)
            updates = ' '.join(f'value = {_lane(src, i)}; if (value < min) min = value;'
                               for i in range(1, int(src[2])))
            return f'uint{w}_t min = {_lane(src, 0)}, value; {updates} ' + _put(reg[2], w, ['min'])
    if m in ('umaxv', 'smaxv') and src and src[2]:
        reg = re.fullmatch(r'([bhsd])(\d+)', args[0])
        if reg and _width(src) == _WIDTH[reg[1]]:
            signed = m == 'smaxv'
            cast = f'(int{_width(src)}_t)' if signed else ''
            value = f'{cast}({_lane(src, 0)})'
            for i in range(1, int(src[2])):
                value = f'{"smax" if signed else "umax"}({value}, {cast}({_lane(src, i)}))'
            return _put(reg[2], _width(src), [value])
    if m in ('addp', 'addv', 'uaddlv', 'saddlv') and src and src[2] and len(args) == 2:
        reg = re.fullmatch(r'([bhsd])(\d+)', args[0])
        if reg:
            values = [_lane(src, i) for i in range(int(src[2]))]
            if m == 'saddlv':
                values = [f'(int64_t)(int{_width(src)}_t)({x})' for x in values]
            else:
                values = [f'(uint64_t)({x})' for x in values]
            return _put(reg[2], _WIDTH[reg[1]], [' + '.join(values)])
    narrow = m.removesuffix('2')
    if narrow in ('addhn', 'sqxtun', 'uqxtn', 'sqxtn', 'sqshrun') and dst and src and dst[2] and src[2] and 2 * _width(dst) == _width(src):
        w, n = _width(dst), int(src[2])
        upper = m.endswith('2')
        if int(dst[2]) != n * (2 if upper else 1):
            return None
        if narrow == 'addhn':
            if len(forms) != 3 or not forms[2] or forms[2].group(2, 3) != src.group(2, 3):
                return None
            values = [f'(uint{w * 2}_t)((uint64_t)({_lane(src, i)}) + (uint64_t)({_lane(forms[2], i)})) >> {w}'
                      for i in range(n)]
        elif narrow == 'uqxtn':
            values = [f'unsigned_narrow({_lane(src, i)}, UINT{w}_MAX)' for i in range(n)]
        elif narrow == 'sqshrun':
            if len(args) != 3 or not args[2].startswith('#'):
                return None
            shift = int(args[2][1:], 0)
            if not 1 <= shift <= w:
                return None
            values = [f'signed_narrow((int{w * 2}_t)({_lane(src, i)}) >> {shift}, 0, UINT{w}_MAX)'
                      for i in range(n)]
        else:
            lo = f'INT{w}_MIN' if narrow == 'sqxtn' else '0'
            hi = f'INT{w}_MAX' if narrow == 'sqxtn' else f'UINT{w}_MAX'
            values = [f'signed_narrow((int{w * 2}_t)({_lane(src, i)}), {lo}, {hi})' for i in range(n)]
        if upper:
            return f'cpu->simd[{dst[1]}][1] = ' + ' | '.join(
                f'((uint64_t)(uint{w}_t)({v}) << {i * w})' for i, v in enumerate(values)) + ';'
        return _put(dst[1], w, values)
    if m in ('shrn', 'shrn2') and dst and src and dst[2] and src[2] and 2 * _width(dst) == _width(src):
        w, n = _width(dst), int(args[2][1:], 0)
        lanes = int(src[2])
        values = [f'({_lane(src, i)}) >> {n}' for i in range(lanes)]
        if m == 'shrn2' and int(dst[2]) == 2 * lanes:
            return f"cpu->simd[{dst[1]}][1] = " + ' | '.join(
                f'((uint64_t)(uint{w}_t)({v}) << {i * w})' for i, v in enumerate(values)) + ';'
        if m == 'shrn' and int(dst[2]) == lanes:
            return _put(dst[1], w, values)
    if m == "xtn2" and dst and src and dst[2] and src[2] and int(dst[2]) == 2 * int(src[2]) and 2 * _width(dst) == _width(src):
        width = _width(dst)
        values = [f"((uint64_t)(uint{width}_t)({_lane(src, i)}) << {i * width})" for i in range(int(src[2]))]
        return f"cpu->simd[{dst[1]}][1] = " + " | ".join(values) + ";"
    if m == "xtn" and dst and src and dst[2] and dst[2] == src[2] and 2 * _width(dst) == _width(src):
        return _put(dst[1], _width(dst), [_lane(src, i) for i in range(int(dst[2]))])
    if m in ('ushll', 'sshll', 'ushll2', 'sshll2', 'shll', 'shll2') and dst and src and dst[2] and src[2]:
        w = _width(src)
        count = int(dst[2])
        if _width(dst) != 2 * w or int(src[2]) != count * (2 if m.endswith('2') else 1):
            return None
        n = int(args[2][1:], 0)
        start = count if m.endswith('2') else 0
        cast = f'(int{w}_t)' if m.startswith('ss') else ''
        return _put(dst[1], 2 * w,
                    [f'(uint64_t){cast}({_lane(src, i + start)}) << {n}' for i in range(count)])
    if m == 'mov' and src and src[5] is not None:
        reg = re.fullmatch(r'([bhsd])(\d+)', args[0])
        if reg and _WIDTH[reg[1]] == _width(src):
            return _put(reg[2], _width(src), [_lane(src, int(src[5], 0))])
    if dst and dst[2] and src and src[2]:
        count, w = int(dst[2]), _width(dst)
        rhs = forms[2] if len(forms) == 3 else None
        lane = lambda vector, i: f'(uint64_t)({_lane(vector, i)})'
        if m in ('uaddlp', 'uadalp') and w == 2 * _width(src) and int(src[2]) == 2 * count:
            values = [f'{lane(src, i * 2)} + {lane(src, i * 2 + 1)}' for i in range(count)]
            if m == 'uadalp':
                values = [f'{value} + {lane(dst, i)}' for i, value in enumerate(values)]
            return _put(dst[1], w, values)
        if m in ('uaddw', 'uaddw2', 'saddw', 'saddw2') and rhs and rhs[2] and src.group(2, 3) == dst.group(2, 3):
            upper = m.endswith('2')
            if w == 2 * _width(rhs) and int(rhs[2]) == count * (2 if upper else 1):
                start = count if upper else 0
                cast = f'(int{w // 2}_t)' if m.startswith('s') else ''
                return _put(dst[1], w, [f'{lane(src, i)} + (uint64_t){cast}({_lane(rhs, start + i)})'
                                         for i in range(count)])
        if m.removesuffix('2') in ('uaddl', 'saddl', 'usubl', 'ssubl') and rhs and rhs[2] and rhs.group(2, 3) == src.group(2, 3):
            start = count if m.endswith('2') else 0
            if w == 2 * _width(src) and int(src[2]) == count + start:
                cast = f'(int{w // 2}_t)' if m.startswith('s') else ''
                op = '-' if 'sub' in m else '+'
                return _put(dst[1], w, [f'(uint64_t){cast}({_lane(src, i + start)}) {op} '
                                         f'(uint64_t){cast}({_lane(rhs, i + start)})' for i in range(count)])
        if m.removesuffix('2') in ('uabdl', 'sabdl') and rhs and rhs[2] and rhs.group(2, 3) == src.group(2, 3):
            start = count if m.endswith('2') else 0
            if w == 2 * _width(src) and int(src[2]) == count + start:
                cast = f'(int64_t)(int{w // 2}_t)' if m.startswith('s') else '(int64_t)'
                values = []
                for i in range(start, start + count):
                    a, b = (f'{cast}({_lane(v, i)})' for v in (src, rhs))
                    values.append(f'({a} < {b} ? {b} - {a} : {a} - {b})')
                return _put(dst[1], w, values)
        if m in ('smull', 'smull2', 'umull', 'umull2', 'smlal', 'smlal2', 'umlal', 'umlal2') and rhs and rhs[2] and rhs.group(2, 3) == src.group(2, 3):
            start = count if m.endswith('2') else 0
            if w == 2 * _width(src) and int(src[2]) == count + start:
                cast = f'(int{w // 2}_t)' if m.startswith('s') else ''
                accum = 'lal' in m
                return _put(dst[1], w, [
                    (f'{lane(dst, i)} + ' if accum else '') +
                    f'(uint64_t){cast}({_lane(src, i + start)}) * (uint64_t){cast}({_lane(rhs, i + start)})'
                    for i in range(count)])
        if m in ('addp', 'sminp', 'smaxp', 'umaxp') and rhs and count % 2 == 0 and src.group(2, 3) == rhs.group(2, 3) == dst.group(2, 3):
            values = []
            for v in (src, rhs):
                for i in range(0, count, 2):
                    a, b = lane(v, i), lane(v, i + 1)
                    if m == 'addp':
                        values.append(f'{a} + {b}')
                    elif m == 'umaxp':
                        values.append(f'umax({a}, {b})')
                    else:
                        op = '<' if m == 'sminp' else '>'
                        values.append(f'(int{w}_t){a} {op} (int{w}_t){b} ? {a} : {b}')
            return _put(dst[1], w, values)
    if not dst or not dst[2] or not src or src.group(2, 3) != dst.group(2, 3):
        return None
    w = _width(dst)
    right = forms[2] if len(forms) == 3 else None
    count = int(dst[2])
    if m in ('zip1', 'zip2', 'uzp1', 'uzp2', 'trn1', 'trn2') and right and count % 2 == 0:
        half = count // 2
        side = int(m[-1]) - 1
        if m.startswith('zip'):
            values = [_lane((src, right)[i % 2], side * half + i // 2) for i in range(count)]
        elif m.startswith('uzp'):
            values = [_lane((src, right)[i // half], 2 * (i % half) + side) for i in range(count)]
        else:
            values = [_lane((src, right)[i % 2], 2 * (i // 2) + side) for i in range(count)]
        return _put(dst[1], w, values)
    if m == 'ext' and len(args) == 4 and forms[2] and forms[2].group(2, 3) == dst.group(2, 3) and w == 8:
        start = int(args[3][1:], 0)
        return _put(dst[1], w, [_lane((src, forms[2])[i // count], i % count)
                                 for i in range(start, start + count)])
    if m in ('rev16', 'rev32', 'rev64'):
        group = int(m[3:]) // w
        if group > 1 and count % group == 0:
            return _put(dst[1], w, [_lane(src, i ^ (group - 1)) for i in range(count)])
    if m == 'clz' and len(args) == 2 and w <= 32:
        return _put(dst[1], w, [f'({_lane(src, i)} ? __builtin_clz((uint32_t)({_lane(src, i)})) - {32 - w} : {w})'
                                for i in range(count)])
    if m == 'rbit' and w == 8 and count in (8, 16) and len(args) == 2:
        code, words = [], []
        for word in range(count // 8):
            bits = f'bits{word}'
            words.append(bits)
            code.append(f'uint64_t {bits} = cpu->simd[{src[1]}][{word}];')
            for shift, mask in ((1, '0x5555555555555555'), (2, '0x3333333333333333'), (4, '0x0f0f0f0f0f0f0f0f')):
                code.append(f'{bits} = (({bits} & UINT64_C({mask})) << {shift}) | '
                            f'(({bits} >> {shift}) & UINT64_C({mask}));')
        return ' '.join([*code, _put(dst[1], 64, words)])
    if m in ('bit', 'bif', 'bsl') and right:
        values = []
        for i in range(count):
            d, x, y = (_lane(f, i) for f in (dst, src, right))
            if m == 'bsl':
                values.append(f'(({d}) & ({x})) | (~({d}) & ({y}))')
            elif m == 'bit':
                values.append(f'(({d}) & ~({y})) | (({x}) & ({y}))')
            else:
                values.append(f'(({d}) & ({y})) | (({x}) & ~({y}))')
        return _put(dst[1], w, values)
    if right and right.group(2, 3) != dst.group(2, 3) and not (
            m in ('mul', 'mla') and right[5] is not None and _width(right) == w):
        return None
    values = []
    for i in range(int(dst[2])):
        x = f'(uint64_t)({_lane(src, i)})'
        y = f'(uint64_t)({_lane(right, int(right[5], 0) if right[5] is not None else i)})' if right else None
        if m == 'mla' and y:
            values.append(f'(uint64_t)({_lane(dst, i)}) + {x} * {y}')
            continue
        if m == 'uqadd' and y:
            values.append(f'UINT{w}_MAX - {x} < {y} ? UINT{w}_MAX : {x} + {y}')
            continue
        if m in ('add', 'sub', 'mul', 'and', 'orr', 'eor', 'bic', 'orn') and y:
            op = {'add': '+', 'sub': '-', 'mul': '*', 'and': '&',
                  'orr': '|', 'eor': '^', 'bic': '& ~', 'orn': '| ~'}[m]
            expr = f'{x} {op} {y}'
        elif m == 'sli' and args[-1].startswith('#'):
            n = int(args[-1][1:], 0)
            expr = f'({x} << {n}) | ({_lane(dst, i)} & UINT64_C({(1 << n) - 1}))'
        elif m == 'sri' and len(args) == 3 and args[2].startswith('#'):
            n = int(args[2][1:], 0)
            if not 1 <= n <= w:
                return None
            old = _lane(dst, i)
            mask = ((1 << n) - 1) << (w - n)
            expr = old if n == w else f'({x} >> {n}) | ({old} & UINT64_C({mask}))'
        elif m == 'uqshl' and len(args) == 3 and args[2].startswith('#'):
            n = int(args[2][1:], 0)
            if not 0 <= n < w:
                return None
            expr = f'{x} > (UINT{w}_MAX >> {n}) ? UINT{w}_MAX : {x} << {n}'
        elif m in ('shl', 'ushr', 'sshr', 'usra', 'ssra') and len(args) == 3 and args[2].startswith('#'):
            n = int(args[2][1:], 0)
            if m in ('sshr', 'ssra'):
                expr = f'(int{w}_t)({x}) >> {min(n, w - 1)}'
            else:
                expr = '0u' if n >= w else f"{x} {'<<' if m == 'shl' else '>>'} {n}"
            if m in ('usra', 'ssra'):
                expr = f'(uint64_t)({_lane(dst, i)}) + (uint64_t)({expr})'
        elif m in ('ushl', 'sshl') and y:
            expr = (f'signed_vector_shift((int{w}_t)({x}), (int8_t)({y}), {w})' if m == 'sshl'
                    else f'vector_shift({x}, (int8_t)({y}), {w})')
        elif m == 'uabd' and y:
            expr = f'{x} >= {y} ? {x} - {y} : {y} - {x}'
        elif m in ('uhadd', 'urhadd', 'uhsub', 'shadd', 'srhadd') and y and w <= 32:
            cast = f'(int{w}_t)' if m.startswith('s') else ''
            op = '-' if m == 'uhsub' else '+'
            rounding = ' + 1' if m in ('urhadd', 'srhadd') else ''
            expr = f'(((int64_t){cast}({x}) {op} (int64_t){cast}({y}){rounding}) >> 1)'
        elif m == 'sqadd' and y and w == 64:
            # Compute the sum modulo 2**64, testing for signed overflow by sign bits.
            total = f'({x} + {y})'
            expr = f'(~({x} ^ {y}) & ({x} ^ {total})) >> 63 ? (uint64_t)INT64_MAX + ({x} >> 63) : {total}'
        elif m in ('shsub', 'sqadd', 'sqdmulh') and y and w <= 32:
            a, b = f'(int64_t)(int{w}_t)({x})', f'(int{w}_t)({y})'
            if m == 'shsub':
                expr = f'({a} - {b}) >> 1'
            elif m == 'sqadd':
                expr = f'signed_narrow({a} + {b}, INT{w}_MIN, INT{w}_MAX)'
            else:
                # Shift the undoubled product to avoid overflowing on INT32_MIN * INT32_MIN.
                expr = f'signed_narrow(({a} * {b}) >> {w - 1}, INT{w}_MIN, INT{w}_MAX)'
        elif m in ('smax', 'smin', 'umax', 'umin') and y:
            cast = ('int' if m[0] == 's' else 'uint') + f'{w}_t'
            op = '>' if m.endswith('max') else '<'
            expr = f'(({cast})({x}) {op} ({cast})({y}) ? {x} : {y})'
        elif m in ('neg', 'not', 'mvn', 'cnt', 'abs') and len(args) == 2:
            expr = {'neg': f'0u - {x}', 'not': f'~{x}', 'mvn': f'~{x}', 'cnt': f'__builtin_popcountll({x})',
                    'abs': f'(int{w}_t)({x}) < 0 ? 0u - {x} : {x}'}[m]
        elif m in ('cmeq', 'cmgt', 'cmge', 'cmlt', 'cmle', 'cmhi', 'cmhs', 'cmtst') and (y or args[-1] in ('#0', '#0.0')):
            y = y or '0u'
            op = dict(cmeq='==', cmgt='>', cmge='>=', cmlt='<', cmle='<=', cmhi='>', cmhs='>=', cmtst='&')[m]
            if m in ('cmgt', 'cmge', 'cmlt', 'cmle'):
                x, y = (f'(int{w}_t)({v})' for v in (x, y))
            expr = f'(({x} {op} {y}) ? UINT64_MAX : 0u)'
        else:
            return None
        values.append(expr)
    return _put(dst[1], w, values)
