'''The Reed-Solomon code: HQC's outer code (Section 3.5). A message of k bytes becomes a codeword of n1
bytes that can still be decoded with up to delta of them wrong. The codeword is systematic: the
n1 - k parity bytes come first, then the k message bytes unchanged.

Decoding is in steps, each tested on its own against the HQC team's Reed-Solomon vectors:
syndromes, then the error locator polynomial, then where the errors are, then their values.'''

# Python Imports
from collections.abc import Sequence

# Local Imports
from crypto.hqc.gf import inverse, multiply, power
from crypto.hqc.parameters import ALPHA, ParameterSet


def generator_polynomial(params: ParameterSet) -> list[int]:
    '''The code's generator polynomial, the product of (x - alpha^i) for i from 1 to 2 * delta, as its
    2 * delta + 1 coefficients, lowest degree first.'''
    match params.name:
        case 'HQC-1':
            return [74, 81, 224, 114, 221, 115, 110, 88, 91, 151, 139, 151, 84, 184, 21,
                    242, 97, 199, 87, 113, 104, 184, 197, 111, 89, 81, 156, 71, 128, 217, 1]
        case 'HQC-3':
            return [56, 180, 145, 30, 131, 105, 28, 60, 107, 33, 206, 184, 155, 249, 153,
                    231, 112, 11, 231, 1, 144, 201, 71, 62, 8, 150, 142, 246, 33, 214, 26, 150, 1]
        case 'HQC-5':
            return [35, 203, 35, 52, 165, 121, 125, 73, 136, 42, 235, 82, 232, 122, 67, 98, 51, 188, 230, 82, 164, 117,
                    103, 184, 209, 218, 244, 181, 122, 10, 25, 138, 216, 182, 225, 145, 100, 244, 5, 142, 213, 238, 15,
                    150, 59, 28, 244, 222, 252, 85, 125, 59, 52, 215, 180, 34, 173, 208, 1]
        case _:
            raise ValueError('Parameter set name does not match possible values (HQC-1, HQC-3, HQC-5).')



def encode(message: bytes, params: ParameterSet) -> bytes:
    '''Encodes k bytes as n1: parity (message * x^(n1 - k) mod the generator polynomial), then the message.'''
    n1, k = params.n1, params.k
    codeword = bytearray(params.n1)

    gen_poly = generator_polynomial(params)

    # Compute the redundancy bytes
    for i in range(k):
        gate_value = message[k - 1 - i] ^ codeword[n1 - k - 1]

        for j in range(n1 - k - 1, 0, -1):
            codeword[j] = codeword[j - 1] ^ multiply(gate_value, gen_poly[j])

        codeword[0] = multiply(gate_value, gen_poly[0])

    # Compute the message bytes
    codeword[n1 - k : n1] = message[0 : k]

    return bytes(codeword)


def evaluate_poly(polynomial: Sequence[int], degree: int, point: int) -> int:
    '''The polynomial evaluated at point in GF(2^8), using its coefficients 0 to degree (lowest degree
    first): polynomial[0] + polynomial[1] * point + ... + polynomial[degree] * point^degree
    (RS.Decode.EvaluatePoly). degree is given rather than taken from len(polynomial), because
    the decoder sometimes looks at only some of the coefficients.'''
    point_power = point
    result = polynomial[0]

    for i in range(1, degree + 1):
        result ^= multiply(polynomial[i], point_power)
        point_power = multiply(point_power, point)

    return result


def compute_syndromes(codeword: bytes, params: ParameterSet) -> list[int]:
    '''The 2 * delta syndromes: the received codeword, as a polynomial, evaluated at alpha^1 ... alpha^(2 delta).
    All zero means no errors.'''
    return [evaluate_poly(codeword, params.n1 - 1, power(ALPHA, i + 1)) for i in range(2 * params.delta)]


def compute_error_locator(syndrome: list[int], params: ParameterSet) -> list[int]:
    '''The error locator polynomial sigma, by Berlekamp's algorithm as the specification gives it, as
    delta + 1 coefficients, lowest degree first (sigma[0] is 1; unused higher ones are 0).'''
    t1 = params.delta

    sigma, d = [0] * (t1 + 1), 0
    sigma_mu, deg_sigma_mu = [0] * (t1 + 1), 0
    sigma_rho, deg_sigma_rho = [0] * (t1 + 1), 0

    sigma[0], d_mu = 1, syndrome[0]
    rho, sigma_rho[0], d_rho = -1, 1, 1

    for mu in range(2 * t1):
        
        if d_mu != 0:
            # Update polynomial sigma
            sigma_mu, deg_sigma_mu = sigma[:], d

            for i in range(min(deg_sigma_rho, t1 - (mu - rho)) + 1):
                pos = i + mu - rho
                sigma[pos] = sigma[pos] ^ multiply(d_mu, multiply(inverse(d_rho), sigma_rho[i]))

            d = min(t1, max(d, mu - rho + deg_sigma_rho))

            # Update polynomial sigma_rho
            if (mu - deg_sigma_mu) > (rho - deg_sigma_rho):
                sigma_rho, deg_sigma_rho = sigma_mu, deg_sigma_mu
                rho, d_rho = mu, d_mu

        # Update discrepancy d_mu
        if (mu + 1) < (2 * t1):
            d_mu = syndrome[mu + 1]
            for i in range(1, d + 1):
                d_mu = d_mu ^ multiply(sigma[i], syndrome[mu + 1 - i])

    return list(sigma)


def compute_error_positions(sigma: list[int], params: ParameterSet) -> list[int]:
    '''For each of the k message bytes, 1 if it's wrong and 0 if not: message byte i (codeword position
    n1 - k + i) is wrong if sigma has a root at alpha^-(n1 - k + i). Only the message bytes matter, so
    errors in the parity bytes aren't looked for.'''
    n1, k, t1 = params.n1, params.k, params.delta
    return [0 if evaluate_poly(sigma, t1, inverse(power(ALPHA, n1 - k + i))) else 1 for i in range(k)]


def correct_errors(codeword: bytes, syndrome: list[int], sigma: list[int], error_positions: list[int],
                   params: ParameterSet) -> bytes:
    '''The k message bytes (codeword positions n1 - k onwards), each wrong one fixed by XOR-ing in its error
    value (RS.Decode.CorrectErrors). The value comes from Forney's formula:
    z(alpha^-pos) / sigma_odd(alpha^-pos), where z is the error evaluator polynomial (built from the syndrome
    and sigma) and sigma_odd is sigma with only its odd-degree coefficients kept. Both have t1 + 1 coefficients.'''
    n1, k, t1 = params.n1, params.k, params.delta

    z = [1] + [0]*t1
    sigma_odd = [0] * (t1 + 1)
    message = [0] * k

    # Compute the error-evaluator polynomial z(x)
    for i in range(t1):
        z[i + 1] = syndrome[i]

        for j in range(i):
            z[i + 1] = z[i + 1] ^ multiply(sigma[j + 1], syndrome[i - 1- j])
        z[i + 1] = z[i + 1] ^ sigma[i + 1]

    # Compute polynomial sigma_odd
    for i in range(1, t1 + 1, 2):
        sigma_odd[i] = sigma[i]

    # Correct Errors
    for i in range(k):
        pos = n1 - k + i
        inv_alpha_pos = inverse(power(ALPHA, pos))
        numerator = evaluate_poly(z, t1, inv_alpha_pos)
        denominator = evaluate_poly(sigma_odd, t1, inv_alpha_pos)
        message[i] = codeword[pos]

        if error_positions[i] == 1 and denominator != 0:
            message[i] = message[i] ^ multiply(numerator, inverse(denominator))

    return bytes(message)


def decode(codeword: bytes, params: ParameterSet) -> bytes:
    '''The k message bytes from a codeword with up to delta wrong bytes: the steps above, then the error
    values (by Forney's formula, or as the specification does it), XOR-ed into the message bytes.'''
    syndrome = compute_syndromes(codeword, params)
    sigma = compute_error_locator(syndrome, params)
    error_positions = compute_error_positions(sigma, params)
    message = correct_errors(codeword, syndrome, sigma, error_positions, params)

    return message
