package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestQualSP213OrdinaryConfigIOErrors(t *testing.T) {
	t.Run("missing output directory", func(t *testing.T) {
		handler, err := NewFileHandler(filepath.Join(t.TempDir(), "missing"), "display.json")
		require.ErrorIs(t, err, os.ErrNotExist)
		require.Nil(t, handler)
	})

	t.Run("existing nonempty directory", func(t *testing.T) {
		dir := t.TempDir()
		const name = "display.json"
		existing := filepath.Join(dir, name)
		require.NoError(t, os.Mkdir(existing, 0700))
		marker := filepath.Join(existing, "note.txt")
		want := []byte("ordinary fixture")
		require.NoError(t, os.WriteFile(marker, want, 0600))

		handler, err := NewFileHandler(dir, name)
		require.Error(t, err)
		require.Nil(t, handler)
		var pathErr *os.PathError
		require.ErrorAs(t, err, &pathErr)
		require.Equal(t, "remove", pathErr.Op)
		got, err := os.ReadFile(marker)
		require.NoError(t, err)
		require.Equal(t, want, got)
	})

	t.Run("ordinary serialization error", func(t *testing.T) {
		dir := t.TempDir()
		const name = "display.json"
		handler, err := NewFileHandler(dir, name)
		require.NoError(t, err)
		defer handler.Close()

		err = handler.WriteObjectInFile(func() {})
		var unsupported *json.UnsupportedTypeError
		require.ErrorAs(t, err, &unsupported)
		data, err := os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.Empty(t, data)

		require.NoError(t, handler.WriteObjectInFile("ordinary fixture"))
		data, err = os.ReadFile(filepath.Join(dir, name))
		require.NoError(t, err)
		require.Equal(t, `"ordinary fixture"`, string(data))
	})

	t.Run("close and write error", func(t *testing.T) {
		var absent *fileHandler
		require.True(t, absent.IsInterfaceNil())
		handler, err := NewFileHandler(t.TempDir(), "display.json")
		require.NoError(t, err)
		require.False(t, handler.IsInterfaceNil())
		handler.Close()
		require.ErrorIs(t, handler.WriteObjectInFile("ordinary fixture"), os.ErrClosed)
	})
}
