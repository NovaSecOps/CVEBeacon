"""Build the parent revision for offline compatibility checks."""
from hashlib import sha256
from pathlib import Path
import shutil


def build_parent(directory):
    source = Path(__file__).resolve().parents[1] / "src" / "cvebeacon"
    package = directory / "cvebeacon"
    shutil.copytree(source, package, ignore=shutil.ignore_patterns("__pycache__"))
    for filename, digest, changes in MODULES:
        path = package / filename
        text = path.read_text(encoding="utf-8")
        for start, stop, original in reversed(changes):
            text = text[:start] + "".join(original) + text[stop:]
        assert sha256(text.encode()).hexdigest() == digest, filename
        path.write_bytes(text.encode())


MODULES = [
    ('backup.py', '803ec270f1e245dc2eeffc5c26b7e0012da372a45027a5b4b11ba0217544882b', [
        (756, 788, []),
        (1125, 1137, []),
        (1375, 1390, []),
        (6552, 6571, []),
        (6573, 6573, ['\n    ', 'if', ' ', 'path', ' ', 'in', ' ', 'protected', ':', '\n        ', 'return']),
        (6621, 6648, []),
        (6698, 6715, [' ']),
        (6760, 6761, []),
        (6789, 6886, []),
        (13750, 14145, []),
        (14504, 14529, ['private_directory']),
        (14534, 14534, [',', ' ', 'owner_only', '=', 'True']),
        (15256, 15281, ['private_directory']),
        (15288, 15294, ['owner_only']),
        (21438, 21468, []),
        (22474, 22481, []),
        (22499, 22513, ['pass', '  ', '#']),
        (22514, 22515, ['The']),
        (22516, 22523, ['manifest']),
        (22524, 22527, ['on']),
        (22528, 22535, ['disk']),
        (22536, 22548, ['is']),
        (22549, 22550, ['complete']),
        (22551, 22567, ['and']),
        (22568, 22585, ['is', ' ', 'the', ' ', 'one', ' ', 'reported', '.']),
        (22757, 22909, []),
        (29240, 29747, []),
        (31262, 31283, ['isinstance']),
        (31288, 31288, [',', ' ', 'str', ')', ' ', 'or', ' ', 'not', ' ', 'Path', '(', 'path', ')', '.', 'is_absolute', '(']),
        (33063, 33084, ['isinstance']),
        (33109, 33109, [',', ' ', 'str', ')', ' ', 'or', ' ', 'not', ' ', 'Path', '(', 'config_row', '[', '"', 'source', '"', ']', ')', '.', 'is_absolute', '(']),
        (34244, 34265, ['isinstance']),
        (34281, 34281, [',', ' ', 'str', ')', ' ', 'or', ' ', 'not', ' ', 'Path', '(', 'row', '[', '"', 'path', '"', ']', ')', '.', 'is_absolute', '(']),
        (39932, 40223, []),
        (44283, 44300, []),
        (44307, 44310, ['#']),
        (44311, 44312, ['Match']),
        (44313, 44315, ['STAGING_FILE']),
        (44316, 44336, ['so', ' ', 'an', ' ', 'interrupted', ' ', 'restore', ' ', 'can', ' ', 'be', ' ', 'cleaned', ' ', 'up', '.', '\n    ']),
        (44386, 44506, ['\n    ']),
        (44566, 44690, []),
        (45148, 45148, ['    ', 'validation', ' ', '=', ' ', 'None', '\n']),
        (45201, 45210, ['candidate']),
        (45213, 45226, ['base', ' ', '/', ' ']),
        (45227, 45233, []),
        (45252, 45253, []),
        (45254, 45260, ['+', ' ', 'secrets', '.', 'token_hex', '(', '4', ')', ')', '\n            ', '_exclusive_directory', '(', 'candidate', ')', '\n            ', 'directory', ' ']),
        (45261, 45266, [' ', 'candidate']),
        (46005, 46022, []),
        (46065, 46082, ['\n            ']),
        (46103, 46120, ['\n            ']),
        (46134, 46151, ['\n            ']),
        (46176, 46189, ['\n        ']),
        (46212, 46225, ['\n        ']),
        (46282, 46346, []),
        (46684, 46684, ['    ', 'finally', ':', '\n        ', 'if', ' ', 'validation', ' ', 'is', ' ', 'not', ' ', 'None', ':', '\n            ', 'validation', '.', 'unlink', '(', 'missing_ok', '=', 'True', ')', '\n']),
        (48308, 48624, []),
        (52091, 52101, []),
        (52467, 52512, []),
        (52846, 52861, ['temporary', '.', 'unlink']),
        (52862, 52885, ['missing_ok']),
        (54083, 54089, ['skip_roles']),
        (54131, 54318, []),
        (54534, 54553, []),
        (54580, 54595, ['temporary', '.', 'unlink']),
        (54597, 54620, ['missing_ok']),
        (54784, 54798, ['skip_roles']),
        (55292, 56417, []),
        (56973, 57035, []),
        (57144, 57144, ['[', '"', 'skip', '"', ']']),
        (64604, 64615, ['skip']),
    ]),
    ('backup_managed.py', '1238e0fdc5af193a8c095b1e735a073e7e53611245860aa3aa63ba8af6011447', [
        (571, 630, []),
        (3730, 3845, []),
        (5276, 5290, []),
        (5312, 5399, []),
        (5405, 5415, []),
    ]),
    ('backup_managed_payload.py', '29150c39528d58d770398458f8806cd74e151e6bd750ae885fdd225a0b0f58b8', [
        (2016, 2022, ['private_storage']),
        (2023, 2040, ['private_file']),
        (2047, 2047, [',', ' ', 'readonly', '=', 'True']),
        (2048, 2101, []),
    ]),
    ('backup_restore.py', '19e5887bf102c71517678922581e108d178b30eebf729c9dc02ccb79f12dd28f', [
        (793, 858, []),
        (912, 925, []),
        (985, 998, []),
        (1403, 1427, ['private_file']),
        (1434, 1434, [',', ' ', 'readonly', '=', 'True']),
        (1454, 1454, [',', ' ', 'share_delete', '=', 'True']),
        (5220, 5322, []),
        (9945, 9957, ['web_assets', '.', 'replace_bytes']),
        (9971, 9971, ['backup', '.', '_encode_manifest', '(']),
        (9983, 9983, [')']),
    ]),
    ('private_storage.py', '660f7052ae12d01fffca0e5b1b60be89d5e344a52a18a46688147183dbe51967', [
        (2554, 2580, []),
        (3304, 3329, []),
    ]),
    ('publication.py', 'b49b39c008e3f5013d6e3cecb7de2cab6720dcacfbdcf0b2f65015cd188a165e', [
        (375, 423, []),
        (634, 911, []),
        (990, 1006, ['os', '.', 'replace']),
        (1007, 1012, ['source']),
        (1014, 1022, ['destination']),
        (1023, 1023, ['\n            ', 'return']),
        (1039, 1046, ['PermissionError']),
        (1070, 1102, ['os', '.', 'name']),
        (1103, 1115, ['!', '=']),
        (1117, 1125, ['nt']),
        (1126, 1230, []),
    ]),
    ('restore_marker.py', '913968b1433f5488380da8abe99cbbd72780807ecc543c7a1afdc1d0f607264d', [
        (893, 935, []),
        (1411, 1615, []),
    ]),
    ('windows_private.py', 'eb883fac9d5729930057eabaf99f03ebb7769238edc89f83c82a41b4a79a975a', [
        (4647, 4748, []),
        (5009, 5027, []),
        (5508, 5574, []),
    ]),
]
