use crate::error::AppError;
use crate::link;
use crate::profile::ProfileRepo;

pub fn copy_as_link(repo: &ProfileRepo<'_>, id: &str) -> Result<String, AppError> {
    let profile = repo.get(id)?;
    Ok(link::serialize(&profile.spec))
}
