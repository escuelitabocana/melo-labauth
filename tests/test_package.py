import melo_labauth


def test_the_version_comes_from_the_package_metadata():
    assert melo_labauth.__version__.count(".") == 2
