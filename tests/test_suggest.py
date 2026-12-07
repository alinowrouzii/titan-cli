import pytest

from titan.cli import main


def test_typo_names_the_closest_command(capsys):
    with pytest.raises(SystemExit) as caught:
        main(["logn"])
    assert caught.value.code == 2
    err = capsys.readouterr().err
    assert "The most similar command is\n\tlogin\n" in err


def test_subcommand_typo_names_the_closest_command(capsys):
    with pytest.raises(SystemExit) as caught:
        main(["cred", "defualt"])
    assert caught.value.code == 2
    err = capsys.readouterr().err
    assert "The most similar command is\n\tdefault\n" in err


def test_distant_typo_stays_silent(capsys):
    with pytest.raises(SystemExit) as caught:
        main(["xyzzy"])
    assert caught.value.code == 2
    err = capsys.readouterr().err
    assert "invalid choice: 'xyzzy'" in err
    assert "most similar" not in err
